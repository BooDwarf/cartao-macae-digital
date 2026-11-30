# Cartão Macaé Digital

[![Backend CI](https://github.com/BooDwarf/cartao-macae-digital/actions/workflows/ci.yml/badge.svg)](https://github.com/BooDwarf/cartao-macae-digital/actions/workflows/ci.yml)

Protótipo funcional e arquitetura **Offline-First** para a digitalização do **Cartão Macaé** (tarifa social de **R$ 1,00** no transporte coletivo municipal de Macaé/RJ), construído com **Python 3.12, FastAPI, PostgreSQL 16, ECDSA P-256** e um **Simulador Web Interativo** servido diretamente pela API.

---

## Por que este projeto foi construído

No **Programa Macaé Cidadão** (Lei Municipal nº 4.483/2018 e Decreto nº 081/2018), moradores cadastrados na **Casa do Cartão Macaé** pagam **R$ 1,00** nas linhas do SIT Macaé e a Prefeitura subsidia a diferença até a tarifa cheia (ex.: R$ 7,00).

No modelo atual, depender apenas do cartão físico cria atritos concretos no dia a dia: quem esquece o plástico em casa paga tarifa cheia, e a reposição de 2ª via envolve custo e espera. Ao mesmo tempo, digitalizar um benefício social exige lidar com duas restrições reais de campo:

1. **Passageiros sem plano de dados móveis** — o cartão digital precisa funcionar com o celular em **Modo Avião**.
2. **Ônibus em áreas de sombra de 4G** (como a Região Serrana) — o validador **Prodata** precisa validar embarques localmente sem guardar chaves privadas nem CPFs de moradores, reconciliando tudo na garagem sem duplicar subsídio nem abrir brechas para fraude.

Com a instituição do **Sistema de Bilhetagem Digital (SBD)** em Macaé (Leis nº 5.243/2024 e nº 5.672/2026), este projeto modela de ponta a ponta as regras municipais, a criptografia offline e a auditoria financeira do subsídio.

---

## Arquitetura Resumida

O sistema é um **monólito modular em camadas** (`routes → services → repositories → PostgreSQL 16`) com:

* **Criptografia ECDSA P-256 (SECP256R1 + SHA-256 / ES256):** compatível nativamente com Web Crypto API, Android Keystore e Apple Secure Enclave. A chave privada do passageiro nasce com `extractable: false` no dispositivo e nunca é transmitida ao servidor.
* **Certificado de Lease (30 dias) + Hotlist:** a Prefeitura assina um Lease ES256 com a chave pública do dispositivo e `resident_token_hash` pseudonimizado. Os validadores mantêm em cache apenas a **Chave Pública Municipal** e a **Hotlist** de cartões revogados/bloqueados.
* **Protocolo único de Challenge-Response:** o próprio validador gera um `challenge_nonce` aleatório a cada aproximação; o celular assina `"{card_public_id}:{challenge_nonce}"` localmente (mesmo em Modo Avião).
* **Máquina de Estados do Motorista & Snapshot Tarifário:** o toque inicia `AWAITING_DRIVER_RELEASE` (janela de 60s); ao confirmar o recebimento de R$ 1,00, o sistema grava `COMPLETED`, congela a tarifa cheia daquele momento (`full_fare_snapshot_brl`) e calcula o subsídio municipal.
* **LGPD por padrão:** CPF armazenado via `cpf_hash` (HMAC-SHA256) + `cpf_encrypted` (Fernet/AES) e exposto na API apenas como `cpf_masked`.

### Fluxo Offline-First (Modo Avião + Ônibus Sem 4G + Sync na Garagem)

```mermaid
sequenceDiagram
    autonumber
    participant App as App Passageiro (Modo Avião)
    participant Val as Validador Prodata (Sem 4G)
    participant Mot as Motorista
    participant API as Backend API + PostgreSQL

    Note over App,API: Provisionamento prévio (1x com Wi-Fi): gera ECDSA P-256 local e recebe Lease ES256 (30d)
    Note over Val,API: Cache prévio na garagem: Chave Pública Municipal + Hotlist

    Val->>App: Gera challenge_nonce + idempotency_key
    App->>App: Assina "{card_public_id}:{nonce}" com chave privada (extractable: false)
    App-->>Val: card_public_id + lease_certificate + device_signature

    Val->>Val: Verifica Hotlist local, assinatura ES256 do Lease, expiração,<br/>assinatura ECDSA P-256 do dispositivo e Anti-Passback local (card_id)
    Val-->>Mot: Display: "MACAE CIDADAO - AGUARDANDO LIBERACAO" (60s)
    Mot->>Val: Confirma R$ 1,00 e libera catraca
    Val->>Val: Grava na fila Store-and-Forward (IndexedDB) com mesma idempotency_key

    Note over Val,API: Ônibus retorna à garagem / sinal 4G restabelecido
    Val->>API: POST /validations/sync (lote Store-and-Forward)
    API->>API: Revalida assinaturas, garante idempotência e anti-replay (savepoints),<br/>detecta USED_AFTER_REVOCATION e CROSS_VALIDATOR_ANTI_PASSBACK
    API-->>Val: Resumo (synced, duplicates_ignored, flagged_fraud, rejected)
```

Para os detalhes completos de modelagem (7 tabelas), contratos REST e ADRs, consulte **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## Como Rodar Localmente em 2 Comandos

### Pré-requisitos
* Docker e Docker Compose

### 1. Preparar variáveis de ambiente e subir a aplicação
```bash
cp .env.example .env && docker compose up -d --build
```

### 2. Aplicar as migrations no PostgreSQL
```bash
docker compose exec api alembic upgrade head
```

Pronto! Agora abra no navegador:

* **Simulador Interativo (3 painéis):** http://localhost:8000/simulator
* **Documentação Interativa (Swagger UI):** http://localhost:8000/docs
* **Healthcheck:** http://localhost:8000/health

> **Dica:** Acesse o simulador em `http://localhost:8000/simulator` (usando `localhost`) para que o navegador disponibilize a **Web Crypto API (`window.crypto.subtle`)** em contexto seguro.

### Roteiro rápido no Simulador (`/simulator`)
1. Clique em **⚡ Setup Rápido de Demo** no topo — faz login como `ADMIN`, cria as linhas `T11` e `T21` (R$ 7,00), provisiona o validador `SIT-PRODATA-DEMO` e baixa a Hotlist + Chave Pública Municipal.
2. Cadastre e aprove um morador no **Painel 3 (Casa do Cartão)** (ou clique em **+ Criar Morador Demo Completo**), e emita o cartão físico se quiser testar coexistência.
3. No **Painel 1 (App do Passageiro)**, provisione o cartão digital (gera chave ECDSA P-256 real no IndexedDB) e ligue o **Modo Avião**.
4. No **Painel 2 (Validador Prodata)**, desligue o **Sinal 4G**, encoste o cartão digital, confirme os R$ 1,00 como motorista, religue o 4G e clique em **Sincronizar Fila na Garagem**.

---

## Testes Automatizados & Cenários Antifraude Cobertos

Os testes rodam contra um banco PostgreSQL isolado (`cartao_macae_test`), aplicando migrations via Alembic e truncando todas as tabelas entre cada caso de teste.

```bash
docker compose exec api pytest -v
```

Para verificar aderência exata entre os modelos SQLAlchemy e as migrations Alembic:

```bash
docker compose exec api alembic check
```

### Principais cenários cobertos pela suíte (`backend/tests/`)
* **Cadastro & LGPD:** rejeição de CPF inválido (Módulo 11 e sequências repetidas), regra estrita de 90 dias do comprovante de residência (incluindo data futura e fronteira exata de 90 dias), colisão de CPF duplicado (com ou sem pontuação), armazenamento apenas de `cpf_hash` + `cpf_encrypted` e mascaramento na API (`cpf_masked`).
* **Cartões, Coexistência & Inatividade:** *Device Binding* atômico (novo cartão digital revoga automaticamente o anterior sem tocar no cartão físico), revogação independente do digital mantendo o físico ativo + atualização da Hotlist, bloqueio automático após 60 dias de inatividade e fluxo completo de reativação assistida com revisão humana na Casa do Cartão.
* **Validação Online, Subsídio & Antifraude:** fluxo completo de tap → `AWAITING_DRIVER_RELEASE` → `confirm-release` com cálculo de subsídio (R$ 7,00 − R$ 1,00 = R$ 6,00), imutabilidade do snapshot tarifário após aumento de passagem, expiração automática em 60s e cancelamento pelo motorista, idempotência de rede por `idempotency_key`, bloqueio de replay attack (`409 REPLAY_DETECTED`), rejeição Zero-Trust de assinatura adulterada, chave errada, Lease expirado e Lease forjado, e anti-passback unificado de 15 min entre físico e digital na mesma linha (liberando outra linha).
* **Store-and-Forward Offline (`POST /validations/sync`):** reconciliação offline válida + reenvio idempotente (`duplicates_ignored`), rejeição de replay no meio do lote com isolamento por savepoint (`begin_nested()`), detecção pós-sync de uso após revogação (`USED_AFTER_REVOCATION`) e fraude cruzada entre validadores na janela de 15 min (`CROSS_VALIDATOR_ANTI_PASSBACK`), ambos gravando `fraud_flag = true` e evento `OFFLINE_FRAUD_DETECTED` em `audit_logs`.
* **Simulador:** verificação de disponibilidade HTTP 200 em `GET /simulator/`.

---

## Limitações Conhecidas & Roadmap (Fase 2)

Este repositório entrega o núcleo completo de backend, criptografia offline, auditoria e simulador web, mas não substitui integrações que dependem de homologação institucional ou hardware proprietário:

* **Emulação NFC em hardware real (Android HCE):** o simulador prova o protocolo Challenge-Response ECDSA P-256 via Web Crypto API no navegador; o transporte físico ISO 7816-4 APDU (`HostApduService` em Kotlin) sobre validadores Prodata reais faz parte da Fase 2.
* **iOS (Apple Wallet Transit / Open Loop):** emulação NFC HCE no iOS exige credenciamento comercial junto à Apple; em produção, a arquitetura ABT já suporta acoplar credenciais Apple Wallet ou cartões EMV Open Loop sem alterar o domínio.
* **Autenticação Gov.br OIDC:** o MVP utiliza `LocalAuthProvider` atrás da interface abstrata `AuthProvider`; a integração oficial Gov.br (nível Prata/Ouro) exige convênio público e entra como novo adaptador da mesma interface.
* **Gestão de Chaves Municipais (KMS/HSM):** em produção, a chave privada municipal ECDSA P-256 e as chaves de criptografia LGPD devem residir em KMS/HSM com rotação por `kid` (já presente no header do Lease ES256).
* **Auditoria Biométrica Facial Assíncrona:** prevista na arquitetura para auditoria administrativa pós-embarque (fora do caminho crítico da catraca), planejada para etapas futuras.

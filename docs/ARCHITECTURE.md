# Arquitetura de Software — Cartão Macaé Digital (v4.0)

> **Projeto de Engenharia de Software**
> Digitalização do benefício municipal de tarifa social (**Cartão Macaé — R$ 1,00**) com operação **Offline-First**, criptografia **ECDSA P-256 (Web Crypto / ES256)**, compatibilidade protocolar com a frota de validadores **Prodata** e controle antifraude para prestação de contas do subsídio público.

---

## 1. Contexto do Problema e Domínio Real (Macaé/RJ)

O **Programa Macaé Cidadão** (Lei Municipal nº 4.483/2018 e Decreto nº 081/2018) garante a moradores cadastrados na **Casa do Cartão Macaé** o pagamento de tarifa social de **R$ 1,00** no transporte coletivo municipal (SIT Macaé), sendo a diferença até a tarifa cheia (ex.: R$ 7,00) subsidiada pela Prefeitura.

### Dores do Modelo Atual
1. **Dependência exclusiva do plástico:** Caso o morador esqueça o cartão físico em casa, precisa pagar a tarifa cheia ou retornar para buscá-lo.
2. **Custo e demora na reposição:** A emissão de 2ª via física gera custo e espera para o morador.
3. **Limitação de conectividade:** Por se tratar de uma tarifa social, o passageiro frequentemente não possui plano de dados móveis ativo no momento do embarque, e ônibus atravessam áreas de sombra de sinal (ex.: Região Serrana de Macaé).
4. **Janela de modernização:** As Leis Municipais nº 5.243/2024 e nº 5.672/2026 instituíram o **Sistema de Bilhetagem Digital (SBD)** em Macaé, separando a operação da bilhetagem das empresas de ônibus e abrindo caminho para credenciais digitais.

---

## 2. Estratégia de Hardware e Multiplataforma

### 2.1 Por que não é possível clonar o cartão físico atual?
Os validadores atuais da frota (**APD Prodata** monocromático e **Prodata Mobility**) utilizam cartões sem contato padrão **ISO/IEC 14443 (13.56 MHz)** da família MIFARE com chaves criptográficas protegidas em módulo físico **SAM (*Secure Access Module*)**. Smartphones modernos geram UIDs aleatórios por segurança e bloqueiam a replicação direta de setores MIFARE proprietários.

### 2.2 Solução Proposta: Protocolo Aberto sobre a Mesma Camada Física
Em vez de tentar emular o legado MIFARE ou exigir câmeras de QR Code (ausentes nos validadores APD Prodata antigos), o projeto adota uma arquitetura **ABT (*Account-Based Ticketing*)** com protocolo de transporte desacoplado (*Ports & Adapters*):

* **Fase 1 (MVP Implementado — Backend + Simulador Web Crypto):** API completa em FastAPI + PostgreSQL 16 + simulador web interativo servido em `/simulator`, executando criptografia real **ECDSA P-256** no navegador via **Web Crypto API** (`extractable: false` em IndexedDB) e validação 100% offline no terminal Prodata simulado.
* **Fase 2 (Roadmap — Hardware Móvel):**
  * **Android (NFC HCE via ISO 7816-4 APDU em Kotlin):** Utiliza a mesma radiofrequência (13.56 MHz / ISO 14443-4) já presente nos validadores Prodata, utilizando a mesma curva **ECDSA P-256** suportada nativamente pelo Android Keystore.
  * **iOS (Apple Wallet Transit / Open Loop EMV):** Como a Apple restringe emulação NFC HCE para apps sem homologação comercial de trânsito, a arquitetura ABT mantém o benefício vinculado ao morador na nuvem, permitindo acoplar credenciais **Apple Wallet** ou vínculo **Open Loop (EMV)** sem alterar as regras de negócio.

---

## 3. Estilo Arquitetural e Fluxo do Sistema

O backend segue o padrão **Monólito Modular em Camadas**, garantindo transações ACID simples no PostgreSQL, baixa latência na catraca e fronteiras claras de responsabilidade:

* **`core/` (Infraestrutura & Segurança):** Configurações (`pydantic-settings`), engine SQLAlchemy, criptografia **ECDSA P-256 / ES256**, proteção LGPD de CPF (HMAC-SHA256 + Fernet) e `AuthProvider` abstrato (JWT + API Key de validadores).
* **`models/` (Persistência Relacional):** 7 tabelas PostgreSQL com constraints nativas (`UNIQUE`, `CHECK`, índice parcial de *Device Binding* e enums nativos).
* **`schemas/` (Contratos):** Validação rigorosa de entrada e saída via Pydantic v2 (sempre expondo dados pseudonimizados/mascarados).
* **`repositories/` (Acesso a Dados):** Única camada autorizada a executar queries no PostgreSQL via SQLAlchemy 2.0.
* **`services/` (Camada de Domínio):** Concentra todas as regras do Cartão Macaé (regra de 90 dias, *Device Binding*, inatividade de 60 dias, máquina de estados do motorista, anti-passback, subsídio, sync offline com savepoints e auditoria).
* **`routes/` (Camada HTTP):** Mapeia endpoints REST, aplica RBAC/API Key e delega integralmente aos serviços.

```text
+-----------------------------------+      Challenge-Response      +-----------------------------------+
|  App Passageiro (Cartão Digital)  |  <---- challenge_nonce ----  |  Validador Prodata (Ônibus)       |
|  - Modo Avião (100% Offline)      |                              |  Cache Local (IndexedDB/SQLite):  |
|  - Chave Privada ECDSA P-256      |  ---- lease_certificate + -> |  - Chave Pública Municipal P-256  |
|    (extractable: false / Keystore)|       device_signature       |  - Hotlist de card_public_id      |
+-----------------+-----------------+       sobre "{card}:{nonce}" |  - Anti-Passback local (card_id)  |
                  |                                                +-----------------+-----------------+
                  | Wi-Fi (1x a cada 30 dias                                         |
                  | para provisionar ou renovar                                      | Online: POST /validations/tap
                  | Certificado de Lease)                                            | Offline: Fila Store-and-Forward
                  v                                                                  |          POST /validations/sync
+------------------------------------------------------------------------------------+-----------------+
|                                   Backend API (Python 3.12 + FastAPI)                                |
|  [AuthProvider / RBAC]  |  [ECDSA P-256 & Lease]  |  [Validation & Subsidy]  |  [Hotlist & Audit]    |
+-----------------------------------------+------------------------------------------------------------+
                                          |
                  +-----------------------+-----------------------+
                  v                                               v
   +-----------------------------+                 +-------------------------------------+
   |        PostgreSQL 16        |                 |  Simulador Web (/simulator)         |
   |  residents | cards | lines  |                 |  - Painel 1: App do Passageiro      |
   |  validators | validations   |                 |  - Painel 2: Validador Prodata      |
   |  reactivation_requests      |                 |  - Painel 3: Casa do Cartão (Admin) |
   |  audit_logs                 |                 +-------------------------------------+
   +-----------------------------+
```

---

## 4. Segurança Criptográfica, LGPD e Operação Offline-First

Para garantir **latência mínima no embarque** sem expor segredos nos validadores dos ônibus, o sistema combina **Assinatura Assimétrica ECDSA P-256 (SECP256R1 + SHA-256 / ES256)**, **Certificado de Lease Temporário**, **Challenge-Response de nonce único** e **Hotlist Centralizada**.

### 4.1 Por que ECDSA P-256 (SECP256R1) em vez de Ed25519?
A curva **NIST P-256 (`SECP256R1`)** com SHA-256 (`ES256`) oferece suporte nativo universal em **Web Crypto API** (Safari iOS, Chrome, Firefox, Edge), **Apple Secure Enclave**, **Android Keystore** e bibliotecas Python (`cryptography` + `PyJWT`). O backend (`backend/app/core/crypto.py`) aceita assinaturas tanto no formato **IEEE P1363 raw (64 bytes `r || s`)** — formato nativo do Web Crypto API — quanto **ASN.1 DER**.

### 4.2 Fluxo Único de `challenge_nonce` Gerado pelo Validador
Não existe endpoint separado de desafio (`/validations/challenge`), evitando um round-trip de rede desnecessário na catraca e permitindo exatamente o mesmo protocolo tanto **Online** quanto **Offline**:

1. **Provisionamento (Online 1x):** O dispositivo do passageiro gera localmente um par de chaves **ECDSA P-256** (`extractable: false`). A chave privada nunca sai do dispositivo; apenas a chave pública (`SPKI PEM`) é enviada a `POST /cards/provision`.
2. **Emissão do Certificado de *Lease* (ES256):** O backend assina com a **Chave Privada Municipal** um JWT compacto (`alg: ES256`, `typ: MACAE-LEASE+JWT`, `iss: cartao-macae-digital`, validade de **30 dias**) contendo:
   `{ card_public_id, resident_token_hash, user_public_key_pem, lease_expires_at, iat, exp }`.
3. **Toque na Catraca (Modo Avião suportado):**
   * O validador Prodata gera localmente um `challenge_nonce` aleatório de uso único e uma `idempotency_key` (UUID v4).
   * O dispositivo do passageiro assina localmente a string canônica **`"{card_public_id}:{challenge_nonce}"`** com sua chave privada P-256 e devolve `{ card_public_id, lease_certificate, device_signature }`.
4. **Verificação Online vs. Offline (Sem 4G):**
   * **Online:** O validador envia o pacote para `POST /validations/tap` (autenticado via `X-Validator-Api-Key`). O backend valida assinatura municipal do Lease, validade, correspondência de chave pública e `resident_token_hash`, assinatura P-256 do dispositivo, status do morador/cartão, inatividade de 60 dias, anti-passback unificado e unicidade de `(card_id, challenge_nonce)`.
   * **Offline (Sem 4G):** O validador **não armazena chaves privadas de moradores nem CPF**. Ele mantém em cache apenas a **Chave Pública Municipal (SPKI PEM)** e a **Hotlist** (`card_public_ids` bloqueados). Localmente, verifica:
     1. Presença na **Hotlist local**;
     2. Assinatura **ES256** e expiração do Certificado de Lease usando a Chave Pública Municipal;
     3. Assinatura **ECDSA P-256** do dispositivo sobre `"{card_public_id}:{challenge_nonce}"` usando a `user_public_key_pem` autenticada dentro do Lease;
     4. **Anti-passback offline por `card_id`** (`card_public_id` + `bus_line_code` na janela de 15 minutos).
   * Após a confirmação do motorista, o embarque é gravado na fila local **Store-and-Forward** mantendo a mesma `idempotency_key` e enviado na garagem via `POST /validations/sync`.

### 4.3 Proteção de Dados Pseudonimizados (LGPD)
O sistema adota **dados pseudonimizados (LGPD)** em todas as fronteiras de exposição e armazenamento:
* **Banco de Dados (`residents`):** O CPF nunca é salvo em texto puro. É armazenado simultaneamente como `cpf_hash` (HMAC-SHA256 determinístico com pepper para busca/unicidade) e `cpf_encrypted` (criptografia autenticada reversível Fernet/AES para conferência legal quando necessária).
* **Respostas da API:** Somente `cpf_masked` (formato `***.456.789-**`) é exposto.
* **Certificado de Lease & Payloads Offline:** Carregam apenas `resident_token_hash` (HMAC-SHA256 com pepper dedicado sobre `resident_id`), sem expor CPF, nome ou dados sensíveis ao terminal do ônibus.

---

## 5. Regras de Negócio Reais (Domínio Municipal)

1. **Separação Cadastro vs. Ativação (Modelo Apple Pay):**
   * *Cadastro Municipal (`POST /residents`):* Valida CPF matematicamente (Módulo 11) e exige comprovante de residência emitido há **no máximo 90 dias** (`residence_proof_issued_at`, não futuro). Nasce em `PENDING_APPROVAL` e só passa para `ACTIVE` após conferência humana (`PATCH /residents/{resident_id}/approve`).
   * *Ativação Digital (`POST /cards/provision`):* Moradores `ACTIVE` provisionam seu cartão digital diretamente, sujeitos a **Device Binding atômico** (índice parcial único no PostgreSQL garante no máximo **1 cartão `DIGITAL` `ACTIVE` por morador**; provisionar novo aparelho revoga automaticamente o digital anterior).
2. **Coexistência Físico + Digital e Bloqueio Independente:**
   * Um morador pode manter cartão `PHYSICAL` e cartão `DIGITAL` ativos simultaneamente.
   * Revogar o cartão `DIGITAL` (`PATCH /cards/{card_id}/revoke`) não altera o cartão `PHYSICAL` e inclui apenas o `card_public_id` revogado na Hotlist.
3. **Anti-Passback (15 minutos) — Online Unificado & Offline + Detecção Cruzada Pós-Sync:**
   * **Online:** Trava unificada por `(resident_id, bus_line_id)` nos últimos 15 minutos — usar o cartão físico na linha `T11` bloqueia o digital na `T11` (`409 ANTI_PASSBACK_ACTIVE`), mas permite embarque imediato em outra linha (ex.: `T21`).
   * **Offline:** O validador aplica **anti-passback local por `card_id`** (`card_public_id` + linha em 15 minutos).
   * **Pós-Sync (`POST /validations/sync`):** Ao reconciliar lotes na garagem, o backend executa **detecção cruzada pós-sync**:
     * `CROSS_VALIDATOR_ANTI_PASSBACK`: detecta uso do mesmo `resident_id` na mesma linha em outro validador dentro da janela de ±15 minutos (ex.: cartão físico em um ônibus e digital em outro).
     * `USED_AFTER_REVOCATION`: detecta uso offline cujo `tapped_at > card.revoked_at` (celular revogado usado em ônibus ainda sem Hotlist atualizada).
     * Ambas marcam `fraud_flag = true` no registro de validação e gravam evento `OFFLINE_FRAUD_DETECTED` na tabela imutável `audit_logs`.
4. **Bloqueio por Inatividade (60 dias) e Reativação Online Assistida:**
   * Se `now - resident.last_benefit_used_at > 60 dias`, o cartão transita automaticamente para `INACTIVE_LOCKED` (`CARD_INACTIVE_60_DAYS`).
   * O morador solicita reativação via `POST /cards/{card_id}/reactivation-requests` com comprovante atualizado (≤ 90 dias). O pedido entra em `PENDING_REVIEW` e somente um operador/admin (`PATCH /admin/reactivations/{request_id}/review`) pode aprovar (destravando o cartão e atualizando a data de uso) ou rejeitar.
5. **Máquina de Estados do Embarque e Snapshot Tarifário:**
   * `AWAITING_DRIVER_RELEASE` → validador exibe `"MACAE CIDADAO - AGUARDANDO LIBERACAO"` com janela de **60 segundos**.
   * `COMPLETED` → motorista confirma recebimento de R$ 1,00 (`/confirm-release`); registra `passenger_paid_brl = 1.00`, congela `full_fare_snapshot_brl` e calcula `municipal_subsidy_brl = max(0, full_fare_snapshot_brl - 1.00)`. Reajustes futuros da linha não alteram o subsídio de viagens antigas.
   * `CANCELLED_BY_DRIVER` → motorista cancela (`/cancel`), tarifa e subsídio zerados.
   * `EXPIRED` → tentativa de confirmação após 60 segundos retorna `409 VALIDATION_EXPIRED` e marca o registro como `EXPIRED`.
   * `DENIED` → recusado na entrada com `denial_reason` explícito.
6. **Sanções Progressivas (Decreto nº 081/2018):**
   * `sanction_status` (`NONE`, `WARNING`, `SUSPENDED`, `PERMANENTLY_BANNED`). Aplicar `SUSPENDED` ou `PERMANENTLY_BANNED` transita `residents.status` para `SUSPENDED` e bloqueia novos embarques.
7. **Idempotência de Rede, Anti-Replay e Isolamento por Savepoint:**
   * `idempotency_key` (`UUID UNIQUE`) garante que retries de rede em `/validations/tap` devolvam `200 OK` (`idempotency_replayed = true`) e em `/validations/sync` contem em `duplicates_ignored` sem duplicar subsídio.
   * `UNIQUE(card_id, challenge_nonce)` impede ataques de replay mesmo com nova `idempotency_key` (`409 REPLAY_DETECTED` online; `REJECTED` no sync).
   * No sync em lote, cada item roda em um **savepoint** (`begin_nested()`), impedindo que um item inválido/conflitante aborte os demais itens válidos do lote.
8. **Autenticação Desacoplada (`AuthProvider` + API Key de Validador):**
   * Usuários (`ADMIN`, `OPERATOR`, `RESIDENT`) autenticam via `LocalAuthProvider` (JWT HS256) atrás da interface abstrata `AuthProvider`, pronta para substituição por **Gov.br OIDC (Prata/Ouro)**.
   * Validadores Prodata autenticam via header `X-Validator-Api-Key`, armazenada no PostgreSQL exclusivamente como hash HMAC-SHA256 (`validators.api_key_hash`).

---

## 6. Modelagem de Dados (PostgreSQL 16 — 7 Tabelas)

| Tabela | Colunas Principais | Finalidade |
| :--- | :--- | :--- |
| **`residents`** | `id` (UUID PK), `cpf_hash` (VARCHAR(64) UNIQUE), `cpf_encrypted` (TEXT), `full_name`, `status` (`PENDING_APPROVAL`, `ACTIVE`, `SUSPENDED`), `sanction_status` (`NONE`, `WARNING`, `SUSPENDED`, `PERMANENTLY_BANNED`), `residence_proof_issued_at` (DATE), `last_benefit_used_at` (TIMESTAMPTZ, nullable), `created_at`, `updated_at` | Cadastro municipal com pseudonimização LGPD de CPF, elegibilidade, inatividade e sanções. |
| **`cards`** | `id` (UUID PK), `resident_id` (FK), `card_public_id` (VARCHAR(32) UNIQUE), `card_type` (`PHYSICAL`, `DIGITAL`), `public_key_pem` (TEXT, nullable), `device_model` (nullable), `lease_expires_at` (TIMESTAMPTZ, nullable), `status` (`ACTIVE`, `INACTIVE_LOCKED`, `REVOKED`), `revoked_at` (TIMESTAMPTZ, nullable), `last_used_at` (TIMESTAMPTZ, nullable), `created_at`, `updated_at` | Credenciais físicas e digitais com índice parcial único (`uq_cards_one_active_digital_per_resident`). |
| **`bus_lines`** | `id` (UUID PK), `code` (VARCHAR(20) UNIQUE, ex.: `T11`, `T21`), `name`, `full_fare_brl` (NUMERIC 10,2), `is_active` (BOOL), `created_at`, `updated_at` | Linhas do SIT Macaé e tarifa cheia vigente. |
| **`validators`** | `id` (UUID PK), `device_code` (VARCHAR(64) UNIQUE, ex.: `SIT-PRODATA-DEMO`), `hardware_model`, `bus_line_id` (FK nullable), `fleet_vehicle_code` (nullable), `api_key_hash` (VARCHAR(64), nullable), `status` (`ACTIVE`, `MAINTENANCE`, `INACTIVE`), `last_hotlist_sync_at` (TIMESTAMPTZ, nullable), `created_at`, `updated_at` | Terminais Prodata da frota, autenticação por API Key hasheada e controle de sincronização da Hotlist. |
| **`validations`** | `id` (UUID PK), `resident_id` (FK), `card_id` (FK), `bus_line_id` (FK), `validator_id` (FK -> `validators.id`), `idempotency_key` (UUID UNIQUE), `challenge_nonce` (VARCHAR(64), `UNIQUE(card_id, challenge_nonce)`), `state` (`AWAITING_DRIVER_RELEASE`, `COMPLETED`, `CANCELLED_BY_DRIVER`, `EXPIRED`, `DENIED`), `denial_reason` (nullable), `full_fare_snapshot_brl` (NUMERIC 10,2), `passenger_paid_brl` (NUMERIC 10,2), `municipal_subsidy_brl` (NUMERIC 10,2), `sync_status` (`ONLINE`, `OFFLINE_SYNCED`), `fraud_flag` (BOOL), `tapped_at`, `completed_at` (nullable), `created_at` | Trilha financeira de embarques, snapshot tarifário, anti-passback, anti-replay e auditoria de subsídio. |
| **`reactivation_requests`** | `id` (UUID PK), `resident_id` (FK), `card_id` (FK), `new_proof_issued_at` (DATE), `proof_document_url`, `status` (`PENDING_REVIEW`, `APPROVED`, `REJECTED`), `reviewed_by_operator` (nullable), `review_notes` (nullable), `created_at`, `reviewed_at` (nullable) | Fila de revisão humana da Casa do Cartão para desbloqueio após 60 dias de inatividade. |
| **`audit_logs`** | `id` (UUID PK), `actor_type` (`RESIDENT`, `OPERATOR`, `VALIDATOR`, `SYSTEM`), `actor_id` (VARCHAR(120), nullable), `action` (VARCHAR(100)), `entity_type` (VARCHAR(64)), `entity_id` (UUID, nullable), `details` (JSONB, nullable), `ip_address` (VARCHAR(45), nullable), `created_at` | Trilha imutável de auditoria administrativa, segurança e alertas `OFFLINE_FRAUD_DETECTED`. |

---

## 7. Contratos da API REST (Endpoints Implementados)

### Infraestrutura, Simulador & Autenticação
* `GET /` — Informações básicas e links para `/simulator/`, `/docs` e `/health`.
* `GET /health` — Verifica saúde da API e conectividade ativa com PostgreSQL (`SELECT 1`).
* `GET /simulator/` — Simulador Web Interativo (3 painéis integrados com Web Crypto API).
* `POST /auth/login` — Emite JWT de desenvolvimento (`ADMIN`, `OPERATOR` ou `RESIDENT`) via `LocalAuthProvider`.

### Linhas & Validadores Prodata
* `POST /bus-lines` — Cadastra linha do SIT Macaé (`ADMIN`).
* `GET /bus-lines` — Lista linhas ativas/inativas.
* `POST /validators` — Provisiona terminal Prodata (`ADMIN`; retorna `api_key` em texto puro uma única vez).
* `GET /validators` — Lista terminais registrados (nunca expõe `api_key_hash`).
* `GET /validators/{device_code}/hotlist?since={iso}` — Retorna Chave Pública Municipal (SPKI PEM) + lista (ou delta) de `card_public_ids` bloqueados (`X-Validator-Api-Key` ou `ADMIN`).

### Moradores & Casa do Cartão
* `POST /residents` — Cadastra morador em `PENDING_APPROVAL` (valida CPF Módulo 11 e comprovante ≤ 90 dias).
* `PATCH /residents/{resident_id}/approve` — Aprova cadastro (`PENDING_APPROVAL` → `ACTIVE`, `OPERATOR`/`ADMIN`).
* `PATCH /residents/{resident_id}/sanction` — Aplica sanção progressiva (`WARNING`, `SUSPENDED`, `PERMANENTLY_BANNED`, `OPERATOR`/`ADMIN`).
* `GET /residents/{resident_id}/validations` — Consulta histórico de embarques do morador (`Owner`/`OPERATOR`/`ADMIN`).
* `GET /admin/reactivations?status=PENDING_REVIEW` — Lista fila de pedidos de reativação (`OPERATOR`/`ADMIN`).
* `PATCH /admin/reactivations/{request_id}/review` — Operador aprova ou rejeita pedido de reativação (`OPERATOR`/`ADMIN`).
* `GET /admin/audit-logs` — Lista trilha imutável de auditoria (`ADMIN`).

### Cartões, Lease & Reativação
* `POST /cards/physical` — Emite cartão físico para morador `ACTIVE` (`OPERATOR`/`ADMIN`).
* `POST /cards/provision` — Provisiona cartão `DIGITAL` com *Device Binding* atômico e devolve Certificado de Lease ES256 (30 dias) (`RESIDENT`/`ADMIN`).
* `POST /cards/{card_id}/renew-lease` — Renova o Certificado de Lease ES256 por +30 dias (`RESIDENT`/`ADMIN`).
* `PATCH /cards/{card_id}/revoke` — Revoga cartão específico de forma independente (`Owner`/`OPERATOR`/`ADMIN`).
* `POST /cards/{card_id}/reactivation-requests` — Solicita reativação de cartão em `INACTIVE_LOCKED` (`RESIDENT`/`ADMIN`).

### Validação, Motorista & Sincronização Offline
* `POST /validations/tap` — Processa toque de cartão físico ou digital (`X-Validator-Api-Key`).
* `POST /validations/{validation_id}/confirm-release` — Motorista confirma recebimento de R$ 1,00 e conclui embarque (`X-Validator-Api-Key`).
* `POST /validations/{validation_id}/cancel` — Motorista cancela embarque pendente (`X-Validator-Api-Key`).
* `POST /validations/sync` — Reconcilia lote *Store-and-Forward* de embarques offline (`X-Validator-Api-Key`).

#### Exemplo Real — `POST /validations/tap`
```json
// Request (Validador Prodata -> Backend, Header: X-Validator-Api-Key)
{
  "card_public_id": "MAC-9F3A21",
  "bus_line_code": "T11",
  "idempotency_key": "8b7d4c10-2a19-4f8e-9c12-1a2b3c4d5e6f",
  "challenge_nonce": "9a4e7c1b2f3d4e5a6b7c8d9e0f1a2b3c",
  "lease_certificate": "<jwt_es256_assinado_pela_chave_municipal>",
  "device_signature": "<assinatura_ecdsa_p256_base64url_sobre_MAC-9F3A21:nonce>"
}

// Response 200 OK (Aguardando motorista receber R$ 1,00)
{
  "validation_id": "3f9a1c20-8e4b-4a12-9f01-55ab23cd44ef",
  "state": "AWAITING_DRIVER_RELEASE",
  "display_message": "MACAE CIDADAO - AGUARDANDO LIBERACAO",
  "denial_reason": null,
  "passenger_fare_brl": "1.00",
  "full_fare_snapshot_brl": "7.00",
  "resident_name": "Maria Clara Silva",
  "expires_in_seconds": 60,
  "idempotency_replayed": false,
  "tapped_at": "2026-11-30T19:10:00Z"
}

// Response 409 Conflict (Anti-Passback ativo)
{
  "validation_id": "9a1c20ff-1122-4b33-8c44-99de00112233",
  "state": "DENIED",
  "display_message": "BENEFICIO JA UTILIZADO NESTA LINHA (15 MIN)",
  "denial_reason": "ANTI_PASSBACK_ACTIVE",
  "passenger_fare_brl": null,
  "full_fare_snapshot_brl": "7.00",
  "resident_name": "Maria Clara Silva",
  "expires_in_seconds": null,
  "idempotency_replayed": false,
  "tapped_at": "2026-11-30T19:15:00Z"
}
```

---

## 8. Tech Stack

| Camada | Tecnologias | Justificativa |
| :--- | :--- | :--- |
| **Backend API** | Python 3.12, FastAPI, Pydantic v2, Uvicorn | Tipagem forte, OpenAPI/Swagger automático e código legível. |
| **Criptografia & LGPD** | `cryptography` (ECDSA P-256 + Fernet), PyJWT (`ES256`/`HS256`) | Padrão compatível com Web Crypto API, Android Keystore e Apple Secure Enclave, além de pseudonimização de CPF. |
| **Banco & Migrations** | PostgreSQL 16, SQLAlchemy 2.0, Alembic | Transações ACID, savepoints, índices parciais e versionamento estrito de schema (`alembic check`). |
| **Simulador Web** | HTML5, Tailwind CSS, Vanilla JS (ES Modules), Web Crypto API, IndexedDB | Zero build pesado, servido diretamente pelo FastAPI em `/simulator`, executando criptografia ECDSA P-256 real no browser. |
| **Testes & CI** | Pytest, HTTPX, PostgreSQL isolado, GitHub Actions | Cobertura automatizada de regras antifraude, offline sync e drift de migrations em todo push/PR. |
| **Infraestrutura Local** | Docker Compose | Ambiente completo reproduzível localmente em 2 comandos. |

---

## 9. Registro de Decisões Arquiteturais (ADRs)

| Decisão | Alternativa Descartada | Motivo |
| :--- | :--- | :--- |
| **Monólito Modular** | Microsserviços + Broker | Reduz latência na catraca, mantém transações ACID simples no PostgreSQL e evita complexidade prematura. |
| **ECDSA P-256 (SECP256R1 / ES256)** | Ed25519 ou TOTP Simétrico | Suporte nativo em Web Crypto API (iOS/browsers), Secure Enclave e Android Keystore, sem guardar segredos dos moradores nos ônibus. |
| **Nonce Único Gerado pelo Validador** | Endpoint `/validations/challenge` | Elimina round-trip extra na catraca e mantém o mesmo protocolo Challenge-Response tanto Online quanto Offline. |
| **Dados Pseudonimizados (LGPD)** | CPF em texto puro / exposição de PII | `cpf_hash` + `cpf_encrypted` no banco, `cpf_masked` na API e `resident_token_hash` no Lease protegem dados pessoais sem perder auditabilidade legal. |
| **Anti-Passback Offline por `card_id` + Detecção Cruzada Pós-Sync** | Exigir rede para bloquear embarque | Preserva a operação do ônibus em zonas sem 4G e detecta fraude cruzada (`CROSS_VALIDATOR_ANTI_PASSBACK`) e uso pós-revogação (`USED_AFTER_REVOCATION`) na sincronização. |
| **`AuthProvider` Abstrato** | Acoplar diretamente ao Gov.br | Integração oficial exige convênio público; a abstração permite plugar Gov.br OIDC sem alterar rotas nem serviços. |

---

## 10. Estrutura Atual do Repositório & Roadmap

```text
cartao-macae-digital/
├── docs/
│   └── ARCHITECTURE.md          # Este documento
├── backend/
│   ├── app/
│   │   ├── core/                # Configs, ECDSA P-256, LGPD, AuthProvider, DB
│   │   ├── models/              # 7 tabelas SQLAlchemy + enums PostgreSQL
│   │   ├── schemas/             # Contratos Pydantic v2
│   │   ├── repositories/        # Acesso ao PostgreSQL
│   │   ├── services/            # Regras de negócio, máquina de estados e sync
│   │   ├── routes/              # Endpoints REST FastAPI
│   │   └── main.py              # App FastAPI + montagem de /simulator
│   ├── migrations/              # Versões Alembic
│   ├── scripts/                 # Helper CLI de assinatura ECDSA P-256
│   ├── tests/                   # Suíte Pytest contra PostgreSQL isolado
│   ├── Dockerfile
│   └── requirements.txt
├── simulator/                   # Simulador Web (App Passageiro + Prodata + Casa do Cartão)
│   ├── index.html
│   ├── app.js
│   ├── crypto.js                # Web Crypto API (ECDSA P-256 / ES256)
│   ├── storage.js               # IndexedDB (CryptoKey + fila offline) & sessão
│   └── styles.css
├── .github/workflows/ci.yml     # Pipeline CI (Alembic + Pytest)
├── docker-compose.yml
├── .env.example
└── README.md
```

### Status das Fases
* **Fase 1 (Concluída):** Fundação PostgreSQL + Alembic (7 tabelas), Backend completo com ECDSA P-256, LGPD, antifraude e Store-and-Forward, Suíte automatizada de testes + CI verde e Simulador Web Interativo em `/simulator`.
* **Fase 2 (Roadmap Futuro):** Aplicativo móvel com módulo **Android NFC HCE (Kotlin `HostApduService` / ISO 7816-4 APDU)**, integração **Apple Wallet Transit / Open Loop (EMV)** e conector oficial **Gov.br OIDC (Prata/Ouro)**.

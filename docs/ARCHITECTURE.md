# Arquitetura de Software — Cartão Macaé Digital (v3.0)

> **Projeto de Engenharia de Software (Portfólio SDE)**
> Digitalização do benefício municipal de tarifa social (**Cartão Macaé — R$ 1,00**) com operação **Offline-First**, compatibilidade protocolar com a frota de validadores **Prodata** e controle antifraude para subsídio público.

---

## 1. Contexto do Problema e Domínio Real (Macaé/RJ)

O **Programa Macaé Cidadão** (Lei Municipal nº 4.483/2018 e Decreto nº 081/2018) garante a moradores cadastrados na **Casa do Cartão Macaé** o pagamento de tarifa social de **R$ 1,00** no transporte coletivo municipal (SIT Macaé), sendo a diferença até a tarifa cheia subsidiada pela Prefeitura.

### Dores do Modelo Atual
1. **Dependência exclusiva do plástico:** Caso o morador esqueça o cartão físico em casa, precisa pagar a tarifa cheia (~R$ 7,00) ou retornar para buscá-lo.
2. **Custo e demora na reposição:** A emissão de 2ª via física custa R$ 39,68 e pode levar até 30 dias.
3. **Limitação de conectividade:** Por se tratar de uma tarifa social, o passageiro frequentemente não possui plano de dados móveis ativo no momento do embarque, e ônibus atravessam áreas de sombra de sinal (ex.: Região Serrana).
4. **Janela de modernização:** As Leis Municipais nº 5.243/2024 e nº 5.672/2026 instituíram o **Sistema de Bilhetagem Digital (SBD)** em Macaé, separando a operação da bilhetagem das empresas de ônibus e abrindo caminho para credenciais digitais.

---

## 2. Estratégia de Hardware e Multiplataforma

### 2.1 Por que não é possível clonar o cartão físico atual?
Os validadores atuais da frota (**APD Prodata** monocromático presente em toda a frota e **Prodata Mobility** mais recente em parte dos ônibus) utilizam cartões sem contato padrão **ISO/IEC 14443 (13.56 MHz)** da família MIFARE com chaves criptográficas protegidas em módulo físico **SAM (*Secure Access Module*)**. Smartphones modernos geram UIDs aleatórios por segurança e bloqueiam a replicação direta de setores MIFARE proprietários.

### 2.2 Solução Proposta: Protocolo Aberto sobre a Mesma Camada Física
Em vez de tentar emular o legado MIFARE ou exigir câmeras de QR Code (ausentes nos validadores APD Prodata antigos), o projeto adota uma arquitetura **ABT (*Account-Based Ticketing*)** com protocolo de transporte desacoplado (*Ports & Adapters*):

* **Android (NFC HCE via ISO 7816-4 APDU):** Utiliza a mesma radiofrequência (13.56 MHz / ISO 14443-4) já presente nos validadores Prodata. Em implantação oficial, exige apenas atualização de firmware/software para reconhecer o AID (*Application Identifier*) da aplicação municipal, sem troca imediata de hardware em toda a frota.
* **iOS (Apple Wallet / Open Loop em Produção):** Como a Apple restringe emulação NFC HCE para apps sem homologação comercial de trânsito, a arquitetura ABT mantém o benefício vinculado ao CPF na nuvem — permitindo acoplar credenciais **Apple Wallet Transit** ou vínculo **Open Loop (EMV)** nos validadores mais novos sem alterar as regras de negócio.
* **Aplicativo Cross-Platform (1 base de código, 2 builds):** Construído em **React Native + Expo (TypeScript)** compartilhando ~90% do código (UI, criptografia offline, gestão do cartão e histórico) entre iOS e Android, isolando apenas a camada de hardware NFC (`HostApduService` em Kotlin no Android).

---

## 3. Estilo Arquitetural e Fluxo do Sistema

O backend segue o padrão **Monólito Modular em Camadas**, garantindo transações ACID simples no PostgreSQL, baixa latência e manutenção direta, com fronteiras claras para extração futura caso a carga de validação precise escalar isoladamente:

* **`routes/` (Camada HTTP):** Recebe requisições, valida contratos via Pydantic e retorna status HTTP. Zero regra de negócio.
* **`services/` (Camada de Domínio):** Concentra todas as regras do Cartão Macaé (criptografia Ed25519, anti-passback, inatividade de 60 dias, validade de 90 dias, máquina de estados do motorista e subsídio).
* **`repositories/` (Camada de Persistência):** Única camada autorizada a executar queries no PostgreSQL via SQLAlchemy.

```text
+---------------------------+        APDU / Payload Offline        +-----------------------------+
|  App Passageiro (Mobile)  | -----------------------------------> |  Validador Prodata (Ônibus) |
|  React Native + Expo      |   [Certificado Lease + Assinatura    |  Cache SQLite Local:        |
|  - Funciona em Modo Avião |    Ed25519 + Timestamp + Card ID]    |  - Chave Pública Municipal  |
|  - Chave Privada Local    |                                      |  - Hotlist de Revogados     |
+---------------------------+                                      |  - Anti-Passback Local      |
              |                                                    +--------------+--------------+
              | Wi-Fi (1x a cada 15-30 dias                                       |
              | para renovar Lease ou                                             | Online: POST /validations/tap
              | enviar reativação)                                                | Offline: Fila Store-and-Forward
              v                                                                   |          POST /validations/sync
+---------------------------------------------------------------------------------+--------------+
|                                  Backend API (Python + FastAPI)                                |
|          [AuthProvider Desacoplado]  |  [Validation & Subsidy Service]  |  [Hotlist Engine]    |
+------------------------------------------------+-----------------------------------------------+
                                                 |
                         +-----------------------+-----------------------+
                         v                                               v
          +-----------------------------+                 +-----------------------------+
          |        PostgreSQL 16        |                 |   Painel Casa do Cartão     |
          |  residents | cards | lines  |                 |   (Revisão Humana Web)      |
          |  validations | reactivations|                 |   - Aprovar cadastros/90d   |
          +-----------------------------+                 |   - Bloquear em assaltos    |
                                                          +-----------------------------+
```

---

## 4. Segurança Criptográfica e Operação Offline-First

Para garantir **latência zero no embarque** sem abrir brechas para fraude offline, o sistema combina **Assinatura Assimétrica (Ed25519)**, **Lease Temporário** e **Hotlist Centralizada**:

### 4.1 Como o Passageiro Embarca Sem Internet (Modo Avião)
1. **Provisionamento (Online 1x):** Ao ativar o cartão digital no app, o smartphone gera localmente um par de chaves **Ed25519**. A **Chave Privada nunca sai do aparelho**; apenas a **Chave Pública** é enviada ao backend.
2. **Emissão do Certificado de *Lease*:** O backend assina com a **Chave Privada Municipal** um certificado compacto contendo `{ card_public_id, user_public_key, lease_expires_at }` (validade de **15 a 30 dias**).
3. **Toque na Catraca (100% Offline):** O app lê o relógio interno do celular, assina `card_public_id + timestamp_atual` usando sua Chave Privada local e transmite o pacote via NFC ao validador.

### 4.2 Como o Validador Verifica Sem 4G e Impede Fraude de Celular Offline
O validador **não armazena chaves secretas nem dados pessoais de moradores**. Ele mantém localmente apenas **1 Chave Pública da Prefeitura** + a **Hotlist** (lista enxuta de `card_public_id` bloqueados):

1. **Autenticidade:** Valida com a Chave Pública Municipal se o Certificado de *Lease* foi emitido pela Prefeitura e se não expirou.
2. **Anti-Clonagem (Replay Attack):** Valida a assinatura do `timestamp_atual` com a `user_public_key` dentro de uma janela estrita de **±30 segundos**. Copiar o pacote NFC não permite reutilizá-lo depois.
3. **Hotlist (Controle do Servidor):** Mesmo que um celular roubado fique permanentemente em modo avião com um *Lease* ainda válido por 20 dias, assim que o bloqueio é registrado no backend (via app/portal ou Casa do Cartão), a Hotlist é sincronizada para os ônibus no primeiro sinal de 4G/garagem e o validador barra o embarque offline instantaneamente.
4. **Anti-Passback Local + Store-and-Forward:** O validador checa no SQLite local se aquele cartão já passou na mesma linha nos últimos 15 minutos, grava o evento como `PENDING_SYNC` e envia o lote ao servidor assim que a conectividade retorna (`POST /validations/sync`).
5. **Auditoria de Consistência Eventual:** Caso ocorra um embarque offline num ônibus sem sinal minutos após um bloqueio (`tapped_at > card.revoked_at`), o backend detecta a divergência na sincronização e gera alerta automático para aplicação de sanção ao CPF.

---

## 5. Regras de Negócio Reais (Domínio Municipal)

1. **Separação Cadastro vs. Ativação (Modelo Apple Pay):**
   * *Cadastro Municipal:* Exige comprovação de residência em Macaé com documento emitido há **no máximo 90 dias** (`residence_proof_issued_at`). Nasce como `PENDING_APPROVAL` e só se torna `ACTIVE` após conferência humana na Casa do Cartão.
   * *Ativação no App:* Moradores já `ACTIVE` ativam o cartão digital sem ir presencialmente à Casa do Cartão, sujeitos a **Device Binding** (apenas **1 cartão `DIGITAL` ativo por CPF**; ativar em novo aparelho revoga automaticamente o anterior).
2. **Coexistência Físico + Digital e Bloqueio Independente:**
   * Um morador pode manter seu cartão `PHYSICAL` e seu cartão `DIGITAL` ativos simultaneamente.
   * Revogar o cartão `DIGITAL` (ex.: roubo de celular, seja pelo portal/app ou ligando para a Casa do Cartão) **não cancela o cartão `PHYSICAL`**, permitindo continuar usando o benefício até adquirir outro aparelho.
3. **Anti-Passback Unificado (15 minutos):**
   * A trava de 15 minutos por linha (`bus_line_id`) é vinculada ao **`resident_id` (CPF)**, não apenas ao `card_id`. Passar o cartão físico trava o digital naquela mesma linha pelos próximos 15 minutos (e vice-versa), bloqueando empréstimo de credencial.
4. **Bloqueio por Inatividade (60 dias) e Reativação Online Assistida:**
   * Se `now - last_used_at > 60 dias`, o cartão transita automaticamente para `INACTIVE_LOCKED`.
   * O morador pode solicitar reativação pelo aplicativo enviando um comprovante atualizado (≤ 90 dias). O pedido entra na fila `PENDING_REVIEW` e **somente um operador humano da Casa do Cartão** pode aprovar ou rejeitar a reativação.
5. **Máquina de Estados do Embarque e Cálculo de Subsídio:**
   * O toque no validador não conclui a viagem imediatamente, pois o passageiro paga R$ 1,00 ao motorista:
     * `AWAITING_DRIVER_RELEASE` → validador exibe *"MACAÉ — Aguardando liberação"*.
     * `COMPLETED` → motorista confirma o recebimento de R$ 1,00 e libera a catraca. O sistema registra `passenger_paid_brl = 1.00` e calcula `municipal_subsidy_brl = bus_line.full_fare_brl - 1.00`.
     * `CANCELLED_BY_DRIVER` → motorista cancela (ex.: passageiro desistiu ou sem troco).
     * `EXPIRED` → sem confirmação do motorista em 60 segundos.
     * `DENIED` → bloqueado na entrada (com `denial_reason` explícito).
6. **Sanções Progressivas e Biometria Facial:**
   * O morador possui `sanction_status` (`NONE`, `WARNING`, `SUSPENDED`, `PERMANENTLY_BANNED`), refletindo o Decreto nº 081/2018.
   * *Decisão de escopo:* A conferência facial não bloqueia a catraca em tempo real (evitando fila e falsos negativos por iluminação); na arquitetura oficial roda de forma **assíncrona** pós-embarque para auditoria administrativa.
7. **Idempotência de Rede:**
   * Toda tentativa de validação gera uma `idempotency_key` (UUID) no validador com restrição `UNIQUE` no PostgreSQL. Retries automáticos por oscilação de 4G devolvem a resposta original sem duplicar cobrança de subsídio nem acionar anti-passback por erro.
8. **Autenticação Desacoplada (`AuthProvider`):**
   * O MVP utiliza `LocalAuthProvider` (JWT + OTP simulado) atrás de uma interface abstrata, projetada para substituição limpa por **Gov.br OIDC (nível Prata/Ouro)** em produção sem alterar a camada de serviços.

---

## 6. Modelagem de Dados (PostgreSQL 16)

| Tabela | Colunas Principais | Finalidade |
| :--- | :--- | :--- |
| **`residents`** | `id` (UUID PK), `cpf` (VARCHAR(11) UNIQUE), `full_name`, `status` (`PENDING_APPROVAL`, `ACTIVE`, `SUSPENDED`), `sanction_status` (`NONE`, `WARNING`, `SUSPENDED`, `PERMANENTLY_BANNED`), `residence_proof_issued_at` (DATE), `created_at` | Cadastro oficial do morador com controle de elegibilidade e sanções. |
| **`cards`** | `id` (UUID PK), `resident_id` (FK), `card_public_id` (UNIQUE), `card_type` (`PHYSICAL`, `DIGITAL`), `public_key_pem` (TEXT, nullable), `device_model` (nullable), `lease_expires_at` (TIMESTAMP, nullable), `status` (`ACTIVE`, `INACTIVE_LOCKED`, `REVOKED`), `revoked_at` (TIMESTAMP, nullable), `last_used_at` (TIMESTAMP, nullable), `created_at` | Credenciais físicas e digitais vinculadas ao morador. Alimenta a Hotlist e a regra de 60 dias. |
| **`bus_lines`** | `id` (UUID PK), `code` (UNIQUE, ex.: `T11`, `T21`), `name`, `full_fare_brl` (NUMERIC 10,2), `is_active` (BOOL) | Linhas da frota SIT Macaé e tarifa cheia vigente para cálculo de subsídio. |
| **`validations`** | `id` (UUID PK), `resident_id` (FK), `card_id` (FK), `bus_line_id` (FK), `validator_id`, `idempotency_key` (UUID UNIQUE), `state` (`AWAITING_DRIVER_RELEASE`, `COMPLETED`, `CANCELLED_BY_DRIVER`, `EXPIRED`, `DENIED`), `denial_reason` (nullable), `passenger_paid_brl` (NUMERIC 10,2), `municipal_subsidy_brl` (NUMERIC 10,2), `sync_status` (`ONLINE`, `OFFLINE_SYNCED`), `fraud_flag` (BOOL), `tapped_at`, `completed_at` (nullable) | Trilha imutável de auditoria financeira, anti-passback e prestação de contas do subsídio municipal. |
| **`reactivation_requests`** | `id` (UUID PK), `resident_id` (FK), `card_id` (FK), `new_proof_issued_at` (DATE), `proof_document_url`, `status` (`PENDING_REVIEW`, `APPROVED`, `REJECTED`), `reviewed_by_operator` (nullable), `review_notes` (nullable), `created_at`, `reviewed_at` (nullable) | Fila de revisão humana da Casa do Cartão para desbloqueio após 60 dias de inatividade. |

---

## 7. Contratos da API REST (Endpoints)

### Infraestrutura & Autenticação
* `GET /health` — Verifica saúde da API e conectividade com o PostgreSQL.
* `POST /auth/login` — Autentica morador ou operador via `AuthProvider` (retorna JWT).

### Moradores & Casa do Cartão (Admin)
* `POST /residents` — Cadastra morador (valida comprovante ≤ 90 dias).
* `PATCH /residents/{resident_id}/approve` — Aprova cadastro pendente (`PENDING_APPROVAL` → `ACTIVE`).
* `PATCH /residents/{resident_id}/sanction` — Aplica advertência, suspensão ou banimento definitivo.
* `GET /admin/reactivations?status=PENDING_REVIEW` — Lista pedidos de reativação para revisão humana.
* `PATCH /admin/reactivations/{request_id}/review` — Operador aprova (destrava cartão) ou rejeita pedido.

### Cartões, Lease & Hotlist
* `POST /cards/provision` — Provisiona cartão `DIGITAL` (recebe `public_key_pem`, revoga digital anterior por *Device Binding* e devolve Certificado de *Lease* assinado pela Chave Municipal).
* `POST /cards/{card_id}/renew-lease` — Renova o Certificado de *Lease* offline por +30 dias.
* `PATCH /cards/{card_id}/revoke` — Revoga cartão específico (usado pelo app ou Casa do Cartão; mantém o físico intacto se revogar o digital).
* `POST /cards/{card_id}/reactivation-requests` — Morador solicita reativação online enviando comprovante ≤ 90 dias.
* `GET /validators/hotlist?since={timestamp}` — Retorna delta de `card_public_id` revogados/bloqueados + Chave Pública Municipal para cache offline nos ônibus.

### Validação, Motorista & Sincronização Offline
* `POST /validations/tap` — Recebe o payload do toque no validador e inicia a máquina de estados.
* `POST /validations/{validation_id}/confirm-release` — Motorista confirma recebimento de R$ 1,00, libera catraca e contabiliza subsídio.
* `POST /validations/{validation_id}/cancel` — Motorista cancela embarque pendente.
* `POST /validations/sync` — Recebe lote de embarques realizados offline (*Store-and-Forward*), garante idempotência e audita uso pós-revogação.
* `GET /residents/{cpf}/validations` — Consulta histórico de embarques e motivos de bloqueio.

#### Exemplo de Contrato — `POST /validations/tap`
```json
// Request (Validador Prodata -> Backend)
{
  "card_public_id": "MAC-9F3A21",
  "lease_certificate": "<jwt_ou_payload_assinado_pela_prefeitura>",
  "tap_timestamp": 1795950932,
  "device_signature": "<assinatura_ed25519_em_base64>",
  "bus_line_code": "T11",
  "validator_id": "SIT-PRODATA-042",
  "idempotency_key": "8b7d4c10-2a19-4f8e-9c12-1a2b3c4d5e6f"
}

// Response 200 OK (Aguardando motorista receber R$ 1,00)
{
  "validation_id": "3f9a1c20-8e4b-4a12-9f01-55ab23cd44ef",
  "state": "AWAITING_DRIVER_RELEASE",
  "display_message": "MACAE CIDADAO - AGUARDANDO LIBERACAO",
  "passenger_fare_brl": 1.00,
  "resident_name": "Carlos H.",
  "expires_in_seconds": 60
}

// Response 409 Conflict (Anti-Passback ativo)
{
  "validation_id": "9a1c20ff-1122-4b33-8c44-99de00112233",
  "state": "DENIED",
  "denial_reason": "ANTI_PASSBACK_ACTIVE",
  "display_message": "BENEFICIO JA UTILIZADO NESTA LINHA (15 MIN)"
}
```

---

## 8. Tech Stack (100% Gratuita — Sem Mac, Sem Custos de Nuvem)

| Camada | Tecnologias | Justificativa |
| :--- | :--- | :--- |
| **Backend API** | Python 3.12, FastAPI, Pydantic v2, Uvicorn | Tipagem clara, Swagger automático para validação manual e alta legibilidade. |
| **Criptografia & Auth** | `cryptography` (Ed25519), PyJWT | Assinatura assimétrica leve para operação offline segura sem expor segredos nos ônibus. |
| **Banco & Migrations** | PostgreSQL 16, SQLAlchemy 2.0, Alembic | Integridade referencial, transações ACID e versionamento de schema. |
| **Testes & CI** | Pytest, HTTPX, GitHub Actions | Cobertura automatizada de todas as regras antifraude e pipeline de CI a cada push. |
| **App Passageiro** | React Native + Expo (TypeScript) | Código único para iOS/Android; testável diretamente em iPhone via **Expo Go** sem macOS. |
| **Módulo NFC Android** | Kotlin (`HostApduService`) + JUnit/Gradle | Implementação real do protocolo APDU ISO 7816-4 validada por testes unitários em JVM. |
| **Simulador Prodata & Admin** | HTML5, Tailwind CSS, JavaScript (Vanilla/React) + IndexedDB/SQLite | Simula o visor amarelo da máquina Prodata (modos Online/Sem 4G + botões do motorista) e o painel da Casa do Cartão. |
| **Infraestrutura Local** | Docker Compose, Git, GitHub, DBeaver | Ambiente reproduzível em qualquer máquina com `docker compose up`. |

---

## 9. Registro de Decisões Arquiteturais (ADRs) e Limitações Conhecidas

| Decisão | Alternativa Descartada | Por que escolhemos esta |
| :--- | :--- | :--- |
| **Monólito Modular** | Microsserviços + Kafka | Evita over-engineering em portfólio, reduz latência na catraca e mantém consistência transacional simples no PostgreSQL. |
| **Ed25519 + Lease** | TOTP Simétrico (HMAC) | Elimina a necessidade de armazenar chaves secretas dos moradores dentro dos validadores dos ônibus. |
| **NFC HCE (APDU) + Ports & Adapters** | Apenas QR Code | Respeita o hardware real dos validadores APD Prodata atuais (sem câmera) e isola o transporte para evoluir para Apple Wallet/Open Loop. |
| **`AuthProvider` Abstrato** | Integração direta Gov.br | Integração oficial exige convênio público; a interface abstrata comprova arquitetura pronta para produção sem travar o MVP. |
| **Testes JVM no módulo Kotlin** | Simulação sem código nativo | Permite provar a correção do protocolo APDU no repositório mesmo sem hardware Android físico disponível no ambiente de desenvolvimento. |

---

## 10. Estrutura de Pastas e Roadmap de Construção

```text
cartao-macae-digital/
├── docs/
│   └── ARCHITECTURE.md          # Este documento
├── backend/
│   ├── app/
│   │   ├── core/                # Configs, Ed25519, JWT, AuthProvider
│   │   ├── models/              # 5 tabelas SQLAlchemy
│   │   ├── schemas/             # Contratos Pydantic
│   │   ├── repositories/        # Acesso ao PostgreSQL
│   │   ├── services/            # Regras de negócio e máquina de estados
│   │   └── routes/              # Endpoints REST FastAPI
│   ├── migrations/              # Versões Alembic
│   ├── tests/                   # Pytest (antifraude, offline, idempotência)
│   ├── Dockerfile
│   └── requirements.txt
├── mobile-app/                  # React Native + Expo (iOS & Android)
├── android-hce-module/          # Kotlin HostApduService (APDU ISO 7816-4) + testes JVM
├── validator-simulator/         # Simulador Prodata (Online/Offline/Motorista) + Painel Casa do Cartão
├── .github/workflows/ci.yml     # Execução automática do Pytest no GitHub
├── docker-compose.yml
└── README.md
```

### Etapas de Desenvolvimento (Commit por Etapa Validada)
1. **Etapa 1 — Fundação & Banco:** `ARCHITECTURE.md`, Docker Compose, PostgreSQL, 5 tabelas SQLAlchemy, Alembic e `GET /health`.
2. **Etapa 2 — Cérebro & Criptografia:** Serviços de Morador (regra 90d), Cartão (*Device Binding*, revogação independente, 60d), Ed25519 + *Lease*, Hotlist e Máquina de Estados do Validador (anti-passback, idempotência, subsídio e sync offline).
3. **Etapa 3 — QA Automatizado & CI:** Suíte completa em Pytest cobrindo todos os cenários de fraude/borda + GitHub Actions verde.
4. **Etapa 4 — Simulador Prodata & Painel Casa do Cartão:** Interface web simulando a catraca amarela (com chave liga/desliga de 4G e confirmação do motorista) + tela do atendente humano.
5. **Etapa 5 — App Passageiro (Expo no iPhone) & Módulo NFC Android (Kotlin):** Demo ponta a ponta funcionando nos seus iPhones + módulo APDU em Kotlin testado em JVM + `README.md` final com vídeo da demo.
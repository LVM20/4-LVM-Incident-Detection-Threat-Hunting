# 🛡️ Projeto 04 — Threat Hunting & Windows Detection Lab

Laboratório prático de **Threat Hunting, Threat Detection e investigação de eventos Windows**, desenvolvido sobre a infraestrutura corporativa virtualizada da **LVM Technologies** e utilizando o **Wazuh SIEM** como plataforma central de monitoramento.

O projeto representa a evolução do ambiente construído nos projetos anteriores, passando de **infraestrutura → hardening → monitoramento → investigação de segurança**.

Foram realizados cenários controlados envolvendo **PowerShell, reconhecimento, persistência, criação de serviços, execução encadeada, autenticação e Defense Evasion**, permitindo investigar como comportamentos potencialmente suspeitos aparecem na telemetria dos endpoints Windows.

> **Aviso:** todas as atividades foram realizadas em ambiente virtualizado e controlado, exclusivamente para fins educacionais.

---

## 📌 Sobre o projeto

O Projeto 04 teve como foco a utilização prática do Wazuh para investigar comportamentos potencialmente relacionados a ataques contra endpoints Windows.

Diferentemente do Projeto 03, que teve como objetivo principal implementar a infraestrutura de **SIEM e coleta de telemetria**, este projeto concentrou-se na **análise dos eventos coletados e na reconstrução das atividades realizadas nos endpoints**.

A investigação utilizou informações como:

* Usuário;
* Endpoint;
* Logon ID;
* Processo pai;
* Processo filho;
* Command Line;
* Event ID;
* Timestamp;
* Regra do Wazuh;
* Contexto de execução;
* Técnica MITRE ATT&CK.

---

# 🎯 Objetivo

O objetivo deste projeto foi desenvolver e validar uma metodologia prática de **Threat Hunting e Windows Detection**.

Durante as investigações foram praticadas:

* Identificação de comportamentos suspeitos;
* Investigação de eventos Windows;
* Análise de Process Creation;
* Análise de processos pai e filhos;
* Análise de Command Line;
* Correlação de eventos;
* Correlação através de Logon IDs;
* Investigação de autenticações;
* Investigação de persistência;
* Análise de PowerShell;
* Investigação de Defense Evasion;
* Mapeamento para MITRE ATT&CK;
* Coleta e documentação de evidências;
* Avaliação das limitações da telemetria.

A metodologia priorizou a análise baseada em **evidências**, evitando classificar automaticamente uma atividade como comprometimento sem informações suficientes.

---

# 🏗️ Ambiente do laboratório

O projeto utiliza a infraestrutura construída nos projetos anteriores da **LVM Technologies**.

### Domínio

```text
lvm.local
```

### Rede

```text
10.10.10.0/24
```

### Hosts utilizados

| Host             | Função                        | Endereço IP   |
| ---------------- | ----------------------------- | ------------- |
| **DC01**         | Active Directory + DNS        | `10.10.10.10` |
| **PC-RH**        | Endpoint Windows — RH         | `10.10.10.20` |
| **PC-FIN**       | Endpoint Windows — Financeiro | `10.10.10.21` |
| **PC-TI**        | Endpoint Windows — TI         | `10.10.10.22` |
| **PC-DIRETORIA** | Endpoint Windows — Diretoria  | `10.10.10.23` |
| **SEC01**        | Wazuh Server                  | `10.10.10.30` |

---

# 🧱 Arquitetura

```text
                         LVM Technologies
                               │
                     ┌─────────┴─────────┐
                     │ Active Directory  │
                     │      DC01         │
                     │   10.10.10.10     │
                     └─────────┬─────────┘
                               │
        ┌──────────────────────┼──────────────────────┐
        │                      │                      │
        ▼                      ▼                      ▼
     PC-RH                  PC-FIN                  PC-TI
  10.10.10.20            10.10.10.21            10.10.10.22
        │                      │                      │
        └──────────────────────┼──────────────────────┘
                               │
                               ▼
                        PC-DIRETORIA
                         10.10.10.23
                               │
                         Wazuh Agents
                               │
                               ▼
                            SEC01
                       Wazuh Server
                        10.10.10.30
                               │
                               ▼
                       Wazuh Dashboard
                               │
                               ▼
                      Threat Hunting
```

---

# 🔧 Tecnologias utilizadas

* Wazuh
* Wazuh Agent
* Wazuh Manager
* Wazuh Dashboard
* Windows Event Logs
* Sysmon
* Active Directory
* Windows Server
* Windows
* PowerShell
* Windows Command Shell
* MITRE ATT&CK
* KVM/QEMU
* Ubuntu Linux
* Threat Hunting
* Process Creation Monitoring
* Authentication Monitoring

---

# 📡 Telemetria analisada

As investigações utilizaram principalmente eventos coletados dos endpoints Windows através do Wazuh.

### Principais Event IDs

| Event ID | Descrição                                          |
| -------: | -------------------------------------------------- |
| **4624** | Successful Logon                                   |
| **4625** | Failed Logon                                       |
| **4688** | Process Creation                                   |
| **4720** | User Account Created                               |
| **4732** | Member Added to Local Security-Enabled Local Group |
| **7045** | Service Installed                                  |

Também foram utilizados eventos do **Sysmon**, principalmente:

| Event ID | Descrição      |
| -------: | -------------- |
|    **1** | Process Create |
|   **11** | File Create    |

---

# ⚙️ Metodologia de investigação

As investigações seguiram uma sequência baseada em Threat Hunting:

```text
Identificação do comportamento
            ↓
Formulação da hipótese
            ↓
Busca no Wazuh
            ↓
Identificação do usuário
            ↓
Identificação do endpoint
            ↓
Análise do processo pai
            ↓
Análise do processo filho
            ↓
Análise da Command Line
            ↓
Correlação temporal
            ↓
Mapeamento MITRE ATT&CK
            ↓
Avaliação de risco
            ↓
Documentação das evidências
```

O principal objetivo foi determinar **o que realmente poderia ser comprovado pela telemetria disponível**.

---

# 🧪 Casos investigados

O projeto foi dividido em **10 cenários práticos de investigação**.

---

## Caso 01 — Criação de Conta e Elevação de Privilégio

Foi investigada a criação da conta:

```text
test.hunt
```

e sua posterior inclusão no grupo local:

```text
Administradores
```

### Eventos

```text
4688 — Process Creation
4720 — User Account Created
4732 — Member Added to Local Security-Enabled Local Group
```

### Cadeia

```text
Administrador
      ↓
net.exe
      ↓
Criação de test.hunt
      ↓
Administradores
```

### MITRE ATT&CK

```text
T1098 — Account Manipulation
```

A atividade demonstrou como uma alteração aparentemente simples pode resultar em aumento de privilégios e deve ser investigada dentro do contexto do usuário e do endpoint.

---

## Caso 02 — Execução de Comandos via PowerShell

Investigação realizada no:

```text
PC-RH
```

envolvendo a conta:

```text
barbara.rh
```

### Processos

```text
powershell.exe
    ├── whoami.exe
    └── net.exe
          └── net1.exe
```

### Evento

```text
4688 — Process Creation
```

Foi possível reconstruir a relação entre processos pai e filhos.

A ausência de eventos PowerShell `4104` limitou a capacidade de reconstruir completamente os comandos executados.

---

## Caso 03 — Reconhecimento Local via PowerShell

Investigação realizada no:

```text
PC-FIN
```

envolvendo:

```text
lais.fin
```

### Ferramentas observadas

```text
whoami.exe
hostname.exe
ipconfig.exe
net.exe
```

Também foram observadas execuções repetidas de `net.exe` em um curto intervalo.

O comportamento apresentou características compatíveis com **System e Network Discovery**, mas não foi suficiente para confirmar comprometimento.

---

## Caso 04 — Reconhecimento Interno via PowerShell

Investigação realizada no:

```text
PC-TI
```

envolvendo:

```text
suporte.ti
```

### Processos

```text
powershell.exe
    ├── whoami.exe
    └── nslookup.exe DC01
```

Também foram correlacionados:

```text
4624 — Successful Logon
4688 — Process Creation
```

A consulta direcionada ao `DC01` foi considerada relevante por envolver um componente crítico da infraestrutura.

---

## Caso 05 — Persistência via Scheduled Task

Foi simulada a criação da tarefa:

```text
LVM-test
```

utilizando:

```text
Payload: notepad.exe
Trigger: At Logon
```

### Cadeia

```text
suporte.ti
      ↓
PowerShell
      ↓
schtasks.exe
      ↓
LVM-test
```

### MITRE ATT&CK

```text
T1053.005 — Scheduled Task/Job: Scheduled Task
```

A criação da persistência foi detectada.

A execução efetiva do payload não foi confirmada pela telemetria disponível.

A tarefa foi posteriormente removida.

---

## Caso 06 — Criação de Serviço Windows

Foi simulada a criação do serviço:

```text
LVM-testservice
```

utilizando:

```text
sc.exe
```

### Eventos

```text
4688 — Process Creation
7045 — Service Installed
```

### Cadeia

```text
Administrador
      ↓
PowerShell
      ↓
sc.exe
      ↓
LVM-testservice
```

### MITRE ATT&CK

```text
T1543.003 — Windows Service
```

A instalação do serviço foi confirmada através do Event ID `7045`.

A execução do `notepad.exe` como payload não foi confirmada pela telemetria disponível.

O serviço foi removido após o teste.

---

## Caso 07 — PowerShell Encoded Command

Foi investigada a execução do PowerShell utilizando:

```text
-enc
```

### Command Line observada

```text
powershell.exe -enc ZQBjAGgAbwAgAEwAVgBNADcA
```

A atividade envolveu:

```text
LVM\suporte.ti
```

e foi registrada pelo:

```text
4688 — Process Creation
```

A presença do parâmetro `-enc` foi considerada relevante para Threat Hunting.

O conteúdo codificado foi analisado durante a investigação, mantendo a classificação baseada na evidência efetivamente observada.

---

## Caso 08 — Execução Encadeada via Command Shell

Foi investigada a cadeia:

```text
PowerShell
      ↓
cmd.exe
      ↓
whoami.exe
```

A telemetria apresentou:

```text
cmd.exe /c whoami
```

seguida da criação do:

```text
whoami.exe
```

O caso demonstrou como o **Process Tree Analysis** pode ser utilizado para reconstruir uma sequência de execução.

---

## Caso 09 — Falhas de Autenticação

Foi investigada uma sequência de falhas de autenticação no:

```text
PC-TI
```

### Evento

```text
4625 — Failed Logon
```

### Regra Wazuh

```text
Rule ID: 60122
Logon Failure - Unknown user or bad password
```

### Contexto

```text
Target User:
suporte.ti@lvm.local

Logon Type:
2

Source IP:
127.0.0.1
```

Foram observadas múltiplas falhas em um curto intervalo.

O comportamento foi considerado relevante para investigação, porém a origem local e o contexto controlado do laboratório impediram a classificação como ataque confirmado.

---

## Caso 10 — Limpeza do Security Log

Foi investigada a execução:

```text
wevtutil.exe cl Security
```

### Cadeia

```text
Administrador
      ↓
PowerShell
      ↓
wevtutil.exe
      ↓
Security Log
```

### Evento

```text
4688 — Process Creation
```

### MITRE ATT&CK

```text
T1070.001 — Clear Windows Event Logs
```

A atividade foi considerada relevante para **Defense Evasion**.

Entretanto, não foi observado um Event ID `1102` no Wazuh que confirmasse adicionalmente a limpeza do Security Log.

Portanto, a investigação foi baseada no `4688` e na Command Line observada.

---

# 🧩 MITRE ATT&CK

Os casos foram contextualizados utilizando técnicas do MITRE ATT&CK.

| Caso | Técnica                            | ID                |
| ---- | ---------------------------------- | ----------------- |
| 01   | Account Manipulation               | `T1098`           |
| 02   | PowerShell                         | `T1059.001`       |
| 03   | System / Network Discovery         | `T1033` / `T1016` |
| 04   | System / Network Discovery         | `T1033`           |
| 05   | Scheduled Task                     | `T1053.005`       |
| 06   | Windows Service                    | `T1543.003`       |
| 07   | PowerShell                         | `T1059.001`       |
| 08   | Windows Command Shell              | `T1059.003`       |
| 09   | Authentication / Credential Access | Contextual        |
| 10   | Clear Windows Event Logs           | `T1070.001`       |

> O mapeamento MITRE foi utilizado como contexto analítico. A identificação de uma técnica não representa, isoladamente, confirmação de comprometimento.

---

# 🔎 Indicadores analisados

Durante as investigações foram analisados campos como:

```text
subjectUserName
subjectDomainName
subjectLogonId
parentProcessName
newProcessName
commandLine
processId
newProcessId
mandatoryLabel
targetUserName
logonType
ipAddress
```

Esses campos permitiram determinar:

* Usuário responsável;
* Endpoint envolvido;
* Processo pai;
* Processo filho;
* Linha de comando;
* Sessão de logon;
* Origem da autenticação;
* Sequência temporal;
* Contexto de segurança.

---

# 📸 Evidências

As evidências foram organizadas individualmente por caso:

```text
evidencias/
│
├── caso01/
├── caso02/
├── caso03/
├── caso04/
├── caso05/
├── caso06/
├── caso07/
├── caso08/
├── caso09/
└── caso10/
```

As capturas incluem:

* Eventos Windows;
* Alertas Wazuh;
* Process Creation;
* Process Trees;
* Command Lines;
* Autenticações;
* Criação de contas;
* Alterações de grupos;
* Scheduled Tasks;
* Windows Services;
* PowerShell;
* Falhas de autenticação;
* Security Log.

---

# 📄 Relatório técnico

O relatório técnico completo está disponível em:

```text
/relatorio
```

O relatório apresenta os detalhes de cada investigação, incluindo:

* Objetivo;
* Hipótese;
* Ambiente;
* Evidências;
* Análise;
* Correlação;
* MITRE ATT&CK;
* Limitações;
* Classificação;
* Conclusão.

---

# 📈 Resultados

Ao final dos dez casos foi possível validar:

* ✅ Threat Hunting baseado em evidências;
* ✅ Investigação de Windows Event Logs;
* ✅ Análise de Process Creation;
* ✅ Process Tree Analysis;
* ✅ Parent/Child Process Analysis;
* ✅ Command-Line Analysis;
* ✅ Correlação através de Logon IDs;
* ✅ Investigação de autenticações;
* ✅ Investigação de PowerShell;
* ✅ Investigação de persistência;
* ✅ Investigação de Scheduled Tasks;
* ✅ Investigação de Windows Services;
* ✅ Investigação de comandos codificados;
* ✅ Investigação de Defense Evasion;
* ✅ Mapeamento para MITRE ATT&CK;
* ✅ Documentação de evidências;
* ✅ Avaliação das limitações de telemetria.

---

# 🧠 Competências desenvolvidas

Durante o projeto foram praticadas competências relacionadas a:

### SOC / Blue Team

* Threat Hunting;
* Threat Detection;
* Alert Investigation;
* Event Correlation;
* Incident Investigation;
* Evidence Collection;
* Behavioral Analysis.

### Windows Security

* Windows Event Logs;
* Security Events;
* Process Creation;
* Authentication Events;
* PowerShell;
* Windows Command Shell;
* Scheduled Tasks;
* Windows Services;
* User and Group Management.

### Wazuh

* Wazuh Agent;
* Wazuh Manager;
* Wazuh Dashboard;
* Alert Analysis;
* Rule Analysis;
* Event Filtering;
* Windows Event Collection.

### MITRE ATT&CK

* Discovery;
* Execution;
* Persistence;
* Privilege Escalation;
* Defense Evasion;
* Account Manipulation;
* Authentication Monitoring.

---

# ⚠️ Limitações

Durante as investigações foram identificadas limitações importantes de telemetria:

* Ausência de Event ID `4104` em algumas investigações PowerShell;
* Command Line ausente em determinados eventos;
* Execução de payload não confirmada em alguns casos;
* Ausência de Event ID `1102` no Caso 10;
* Necessidade de correlação entre diferentes Event IDs;
* Dificuldade de determinar intenção apenas através de eventos isolados.

Essas limitações fazem parte do processo de investigação e demonstram a importância de ampliar a visibilidade em ambientes reais.

---

# 🚀 Próximas evoluções

Como evolução do laboratório, podem ser implementados:

* PowerShell Script Block Logging;
* PowerShell Module Logging;
* Regras customizadas no Wazuh;
* Decoders personalizados;
* Sigma Rules;
* Active Response;
* Playbooks de SOC;
* Incident Response;
* Integração com TheHive;
* Integração com MISP;
* Network Telemetry;
* DNS Monitoring;
* IDS/IPS;
* Automação de resposta;
* Simulações mais avançadas de ataque e detecção.

---

# 🗂️ Estrutura do projeto

```text
04-LVM-Threat-Hunting/
│
├── README.md
│
├── casos/
│   ├── caso01/
│   ├── caso02/
│   ├── caso03/
│   ├── caso04/
│   ├── caso05/
│   ├── caso06/
│   ├── caso07/
│   ├── caso08/
│   ├── caso09/
│   └── caso10/
│
├── evidencias/
│   ├── caso01/
│   ├── caso02/
│   ├── caso03/
│   ├── caso04/
│   ├── caso05/
│   ├── caso06/
│   ├── caso07/
│   ├── caso08/
│   ├── caso09/
│   └── caso10/
│
└── relatorio/
```

---

# 🏁 Conclusão

O **Projeto 04 — Threat Hunting & Windows Detection Lab** representou a evolução do laboratório LVM Technologies da etapa de monitoramento para a etapa de **investigação de segurança**.

Através dos dez casos desenvolvidos, foi possível investigar comportamentos relacionados a:

```text
Account Manipulation
      ↓
PowerShell
      ↓
Discovery
      ↓
Persistence
      ↓
Execution
      ↓
Authentication
      ↓
Defense Evasion
```

A utilização do Wazuh permitiu correlacionar diferentes informações provenientes dos endpoints Windows, possibilitando analisar:

```text
Usuário
   ↓
Logon ID
   ↓
Processo Pai
   ↓
Processo Filho
   ↓
Command Line
   ↓
Evento Windows
   ↓
Wazuh Alert
   ↓
MITRE ATT&CK
```

Um dos principais resultados do projeto foi compreender que **detectar um comportamento não significa automaticamente confirmar um ataque**.

A qualidade de uma investigação depende da capacidade de correlacionar evidências, compreender o contexto e reconhecer as limitações da telemetria disponível.

Todas as atividades foram realizadas em **ambiente controlado e autorizado**, utilizando comportamentos simulados para desenvolver competências práticas de **SOC, Blue Team, Threat Hunting e Windows Detection**.

O projeto estabelece a base para a próxima etapa do laboratório: **Incident Response**, onde os comportamentos detectados passam a ser tratados através de processos estruturados de contenção, erradicação, recuperação e documentação.

---

## 📌 Status

```text
Projeto: Threat Hunting & Windows Detection Lab
Casos: 10
Status: Concluído
Ambiente: Laboratório corporativo virtualizado
SIEM: Wazuh
Endpoints: Windows
Resultado: 10 cenários investigados e documentados
```

---

## 👨‍💻 Autor

**Leonardo Poncham**

**Foco:** Cybersecurity | SOC | Blue Team | Threat Hunting | SIEM

# 🛡️ Projeto 04 — Threat Hunting & Windows Detection Lab

Laboratório prático de **Threat Hunting, Threat Detection e investigação de eventos Windows**, desenvolvido sobre a infraestrutura virtualizada da **LVM Technologies** e utilizando o **Wazuh SIEM**.

O projeto representa a evolução do laboratório de **infraestrutura → hardening → monitoramento → investigação de segurança**.

Foram realizados cenários controlados envolvendo **PowerShell, Discovery, Persistence, Execution, Authentication e Defense Evasion**.

> **Aviso:** todas as atividades foram realizadas em ambiente virtualizado e controlado, exclusivamente para fins educacionais.

---

## 🎯 Objetivo

Desenvolver e validar uma metodologia prática de **Threat Hunting e Windows Detection**.

Durante o projeto foram praticados:

* Investigação de Windows Event Logs;
* Process Creation;
* Process Tree Analysis;
* Parent/Child Process Analysis;
* Command-Line Analysis;
* Correlação de eventos;
* Correlação por Logon ID;
* Investigação de autenticações;
* PowerShell;
* Persistência;
* Defense Evasion;
* MITRE ATT&CK;
* Coleta de evidências;
* Avaliação de limitações de telemetria.

A investigação foi baseada em **evidências**, evitando classificar comportamentos como comprometimento sem informações suficientes.

---

## 🏗️ Ambiente

| Host             | Função                        | IP            |
| ---------------- | ----------------------------- | ------------- |
| **DC01**         | Active Directory + DNS        | `10.10.10.10` |
| **PC-RH**        | Endpoint Windows — RH         | `10.10.10.20` |
| **PC-FIN**       | Endpoint Windows — Financeiro | `10.10.10.21` |
| **PC-TI**        | Endpoint Windows — TI         | `10.10.10.22` |
| **PC-DIRETORIA** | Endpoint Windows — Diretoria  | `10.10.10.23` |
| **SEC01**        | Wazuh Server                  | `10.10.10.30` |

**Domínio:** `lvm.local`
**Rede:** `10.10.10.0/24`

---

## 🧱 Arquitetura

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

## 📡 Telemetria

Principais eventos analisados:

| Event ID | Descrição              |
| -------- | ---------------------- |
| **4624** | Successful Logon       |
| **4625** | Failed Logon           |
| **4688** | Process Creation       |
| **4720** | User Account Created   |
| **4732** | Local Group Membership |
| **7045** | Service Installed      |

Também foram utilizados eventos Sysmon, principalmente:

* **1 — Process Create**
* **11 — File Create**

Principais campos analisados:

```text
subjectUserName
subjectLogonId
parentProcessName
newProcessName
commandLine
processId
newProcessId
targetUserName
logonType
ipAddress
```

---

## 🔎 Metodologia

```text
Comportamento
     ↓
Hipótese
     ↓
Busca no Wazuh
     ↓
Usuário / Endpoint
     ↓
Process Tree
     ↓
Command Line
     ↓
Correlação temporal
     ↓
MITRE ATT&CK
     ↓
Avaliação
     ↓
Evidências
```

---

# 🧪 Casos Investigados

## Caso 01 — Criação de Conta e Privilégio

Investigação da criação de `test.hunt` e inclusão no grupo **Administradores**.

```text
4688 → Process Creation
4720 → User Account Created
4732 → Group Membership
```

**MITRE:** `T1098 — Account Manipulation`

---

## Caso 02 — Execução via PowerShell

Investigação no **PC-RH** envolvendo `barbara.rh`.

```text
powershell.exe
    ├── whoami.exe
    └── net.exe
          └── net1.exe
```

**Evento:** `4688`

A ausência do `4104` limitou a análise do conteúdo dos comandos PowerShell.

---

## Caso 03 — Reconhecimento Local

Investigação no **PC-FIN** envolvendo `lais.fin`.

```text
whoami.exe
hostname.exe
ipconfig.exe
net.exe
```

Foram observadas execuções repetidas de `net.exe`.

Comportamento considerado relevante para **Discovery**, sem evidências suficientes para confirmar comprometimento.

---

## Caso 04 — Reconhecimento Interno

Investigação no **PC-TI** envolvendo `suporte.ti`.

```text
powershell.exe
    ├── whoami.exe
    └── nslookup.exe DC01
```

Foram correlacionados eventos `4624` e `4688`.

---

## Caso 05 — Scheduled Task

Simulação de persistência através da tarefa:

```text
LVM-test
Payload: notepad.exe
Trigger: At Logon
```

**MITRE:** `T1053.005`

A criação foi detectada, mas a execução do payload não foi confirmada pela telemetria disponível.

---

## Caso 06 — Windows Service

Simulação de criação do serviço:

```text
LVM-testservice
```

através de `sc.exe`.

```text
4688 → Process Creation
7045 → Service Installed
```

**MITRE:** `T1543.003`

O serviço foi posteriormente removido.

---

## Caso 07 — PowerShell Encoded Command

Investigação de:

```text
powershell.exe -enc ZQBjAGgAbwAgAEwAVgBNADcA
```

**MITRE:** `T1059.001 — PowerShell`

O uso de `-enc` foi tratado como indicador relevante para investigação, sem assumir conteúdo além da evidência disponível.

---

## Caso 08 — Execução Encadeada

Investigação da cadeia:

```text
PowerShell
    ↓
cmd.exe
    ↓
whoami.exe
```

A análise demonstrou como o **Process Tree** pode reconstruir uma sequência de execução.

---

## Caso 09 — Falhas de Autenticação

Investigação de múltiplos eventos:

```text
4625 — Failed Logon
Rule ID: 60122
```

Contexto analisado:

```text
Target User: suporte.ti@lvm.local
Logon Type: 2
Source IP: 127.0.0.1
```

A atividade foi considerada relevante para investigação, mas não como ataque confirmado.

---

## Caso 10 — Limpeza do Security Log

Investigação da execução:

```text
wevtutil.exe cl Security
```

```text
Administrador
      ↓
PowerShell
      ↓
wevtutil.exe
      ↓
Security Log
```

**MITRE:** `T1070.001 — Clear Windows Event Logs`

A atividade foi considerada relevante para **Defense Evasion**.

Não foi observado `Event ID 1102`, portanto a investigação foi baseada no `4688` e na Command Line.

---

# 🧩 MITRE ATT&CK

| Caso | Técnica                  | ID                |
| ---- | ------------------------ | ----------------- |
| 01   | Account Manipulation     | `T1098`           |
| 02   | PowerShell               | `T1059.001`       |
| 03   | Discovery                | `T1033` / `T1016` |
| 04   | Discovery                | `T1033`           |
| 05   | Scheduled Task           | `T1053.005`       |
| 06   | Windows Service          | `T1543.003`       |
| 07   | PowerShell               | `T1059.001`       |
| 08   | Windows Command Shell    | `T1059.003`       |
| 09   | Authentication           | Contextual        |
| 10   | Clear Windows Event Logs | `T1070.001`       |

> O mapeamento MITRE representa contexto analítico e não confirmação automática de comprometimento.

---

# 📸 Evidências

As evidências estão organizadas por caso:

```text
evidencias/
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

As capturas incluem eventos Windows, alertas Wazuh, Process Trees, Command Lines, autenticações, Scheduled Tasks e Windows Services.

---

# 📄 Relatório técnico

```text
relatorio/
```

Contém os detalhes completos das investigações, evidências, análise, MITRE ATT&CK, limitações e conclusões.

---

# 📈 Resultados

Ao final do projeto foi possível validar:

* ✅ Threat Hunting baseado em evidências;
* ✅ Investigação de Windows Event Logs;
* ✅ Process Creation;
* ✅ Process Tree Analysis;
* ✅ Command-Line Analysis;
* ✅ Correlação por Logon ID;
* ✅ Investigação de autenticações;
* ✅ Investigação de PowerShell;
* ✅ Investigação de persistência;
* ✅ Investigação de Scheduled Tasks;
* ✅ Investigação de Windows Services;
* ✅ Investigação de Defense Evasion;
* ✅ Mapeamento MITRE ATT&CK;
* ✅ Documentação de evidências.

---

# 🧠 Competências desenvolvidas

### SOC / Blue Team

* Threat Hunting;
* Threat Detection;
* Event Correlation;
* Alert Investigation;
* Behavioral Analysis;
* Evidence Collection.

### Windows Security

* Windows Event Logs;
* Process Creation;
* Authentication Events;
* PowerShell;
* Windows Command Shell;
* Scheduled Tasks;
* Windows Services.

### Wazuh

* Wazuh Agent;
* Wazuh Manager;
* Wazuh Dashboard;
* Event Filtering;
* Rule Analysis;
* Alert Investigation.

---

# ⚠️ Limitações

Durante as investigações foram identificadas:

* Ausência de `4104` em algumas análises PowerShell;
* Command Line ausente em determinados eventos;
* Payloads não confirmados em alguns casos;
* Ausência de `1102` no Caso 10;
* Necessidade de correlação entre diferentes eventos;
* Limitação para determinar intenção através de eventos isolados.

Essas limitações demonstram a importância de ampliar a telemetria em ambientes reais.

---

# 🚀 Próximas evoluções

* PowerShell Script Block Logging;
* Sysmon com maior cobertura;
* Regras customizadas no Wazuh;
* Sigma Rules;
* Active Response;
* Playbooks de SOC;
* Incident Response;
* TheHive;
* MISP;
* Network Telemetry;
* Automação de resposta;
* Novos cenários de Threat Detection.

---

# 🏁 Conclusão

O **Projeto 04 — Threat Hunting & Windows Detection Lab** representou a evolução do laboratório da etapa de monitoramento para a **investigação de segurança**.

Os dez casos permitiram analisar comportamentos relacionados a:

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

A utilização do Wazuh possibilitou correlacionar **usuários, processos, Logon IDs, Command Lines e eventos Windows**, permitindo reconstruir diferentes atividades nos endpoints.

O principal aprendizado foi compreender que **detectar um comportamento não significa automaticamente confirmar um ataque**. Uma investigação eficiente depende de contexto, correlação e evidências suficientes.

Todas as atividades foram realizadas em **ambiente controlado e autorizado**, servindo como base para a próxima etapa do laboratório: **Incident Response**.

---

## 📌 Status

```text
Projeto: Threat Hunting & Windows Detection Lab
Casos: 10
Status: Concluído
Ambiente: Laboratório corporativo virtualizado
SIEM: Wazuh
Resultado: 10 cenários investigados e documentados
```

---

## 👨‍💻 Autor

**Leonardo Poncham**

**Foco:** Cybersecurity | SOC | Blue Team | Threat Hunting | SIEM

# 🛡️ Projeto 04 — Incident-Detection-Threat-Hunting

## 📌 Sobre o projeto

Neste projeto foi desenvolvido um laboratório prático de **Threat Hunting, Threat Detection e análise de eventos Windows**, utilizando o **Wazuh SIEM** integrado ao ambiente corporativo simulado da **LVM Technologies**.

O projeto utiliza a infraestrutura construída nos projetos anteriores para simular diferentes comportamentos potencialmente relacionados a ataques contra endpoints Windows.

Foram realizados cenários controlados envolvendo **PowerShell, reconhecimento local e interno, persistência, criação de serviços, execução de comandos, falhas de autenticação e técnicas de evasão**, permitindo investigar como essas atividades aparecem na telemetria coletada pelo Wazuh.

O objetivo principal foi desenvolver uma metodologia prática de investigação baseada em **evidências, correlação de eventos, análise de processos, usuários, sessões e linhas de comando**, evitando classificar uma atividade como maliciosa sem evidências suficientes.

---

## 🎯 Objetivo

O projeto teve como objetivo desenvolver e validar uma metodologia de Threat Hunting capaz de:

* Identificar comportamentos potencialmente suspeitos.
* Investigar atividades em endpoints Windows.
* Correlacionar eventos de segurança.
* Analisar processos pai e filhos.
* Identificar usuários envolvidos.
* Analisar linhas de comando.
* Investigar eventos de autenticação.
* Identificar mecanismos de persistência.
* Correlacionar eventos com técnicas MITRE ATT&CK.
* Avaliar limitações da telemetria.
* Produzir evidências técnicas das investigações.
* Diferenciar atividade legítima, suspeita e comprometimento confirmado.

---

## 🏗️ Ambiente do laboratório

O laboratório utiliza a infraestrutura corporativa virtualizada da **LVM Technologies**, construída sobre **KVM/QEMU**.

### Hosts utilizados

| Host             | Função                        |
| ---------------- | ----------------------------- |
| **DC01**         | Active Directory / DNS        |
| **SEC01**        | Wazuh Server                  |
| **PC-RH**        | Endpoint Windows — RH         |
| **PC-FIN**       | Endpoint Windows — Financeiro |
| **PC-TI**        | Endpoint Windows — TI         |
| **PC-DIRETORIA** | Endpoint Windows — Diretoria  |

### Rede

```text
10.10.10.0/24
```

### Domínio

```text
lvm.local
```

---

## 🔧 Tecnologias utilizadas

* Wazuh
* Windows Event Logs
* Active Directory
* Windows Server
* Windows
* PowerShell
* Windows Command Shell
* Sysmon
* MITRE ATT&CK
* KVM/QEMU
* Ubuntu Linux
* Threat Hunting
* Process Creation Monitoring
* Authentication Monitoring

---

## ⚙️ Metodologia de investigação

As investigações foram realizadas utilizando principalmente eventos coletados pelo Wazuh a partir dos endpoints Windows.

Entre os principais dados analisados estão:

```text
Usuário
    ↓
Logon ID
    ↓
Processo pai
    ↓
Processo filho
    ↓
Command Line
    ↓
Endpoint
    ↓
Evento Windows
    ↓
Técnica MITRE ATT&CK
```

Essa abordagem permitiu reconstruir cadeias de execução e analisar o contexto de cada atividade.

---

## 🧩 Casos investigados

Durante o projeto foram desenvolvidos **10 cenários práticos de Threat Hunting e detecção**.

### Caso 01 — Investigação inicial

Validação da capacidade de monitoramento do ambiente e análise inicial da telemetria dos endpoints.

---

### Caso 02 — Execução de Comandos e Reconhecimento via PowerShell

Investigação realizada no **PC-RH**, envolvendo a conta `barbara.rh`.

Foram analisadas execuções de:

```text
powershell.exe
    ├── whoami.exe
    └── net.exe
            └── net1.exe
```

O caso demonstrou a utilização do **Event ID 4688** para reconstrução de processos pai e filhos.

---

### Caso 03 — Reconhecimento Local via PowerShell

Investigação realizada no **PC-FIN**, envolvendo a conta `lais.fin`.

Foram observadas ferramentas nativas utilizadas para reconhecimento:

```text
powershell.exe
    ├── whoami.exe
    ├── hostname.exe
    ├── ipconfig.exe
    └── net.exe
```

Também foi analisada a execução repetida de `net.exe` em poucos segundos.

---

### Caso 04 — Reconhecimento Interno via PowerShell

Investigação realizada no **PC-TI**, envolvendo a conta `suporte.ti`.

Foram analisados:

```text
powershell.exe
    ├── whoami.exe
    └── nslookup.exe DC01
```

Também foram correlacionados eventos de autenticação `4624` com eventos de criação de processos `4688`.

O caso demonstrou a importância de investigar consultas direcionadas a componentes críticos da infraestrutura, como o controlador de domínio.

---

### Caso 05 — Persistência via Scheduled Task

Foi simulada a criação de uma **Scheduled Task** utilizando:

```text
Nome: LVM-test
Payload: notepad.exe
Trigger: At logon
```

A atividade foi realizada através de:

```text
PowerShell
    ↓
schtasks.exe
    ↓
LVM-test
```

A criação da persistência foi detectada através do **Event ID 4688**.

A execução do payload não foi considerada confirmada pela telemetria disponível.

**MITRE ATT&CK:**

```text
T1053.005 — Scheduled Task/Job: Scheduled Task
```

---

### Caso 06 — Criação de Serviço Windows

Foi simulada a criação do serviço:

```text
LVM-testservice
```

utilizando:

```text
PowerShell
    ↓
sc.exe
    ↓
LVM-testservice
```

Foram correlacionados:

```text
Event ID 4688 — Process Creation
Event ID 7045 — Service Installed
```

O serviço foi configurado para utilizar `notepad.exe` e a conta `LocalSystem`.

**MITRE ATT&CK:**

```text
T1543.003 — Windows Service
```

A atividade foi posteriormente removida e o endpoint restaurado.

---

### Caso 07 — PowerShell Encoded Command

Foi realizada uma simulação de execução de PowerShell utilizando o parâmetro:

```text
powershell.exe -enc
```

A telemetria do Wazuh registrou a linha de comando contendo o conteúdo codificado.

Exemplo observado:

```text
powershell.exe -enc ZQBjAGgAbwAgAEwAVgBNADcA
```

A investigação demonstrou que a atividade podia ser identificada através do **Event ID 4688**, mesmo sem a decodificação automática do conteúdo pelo Wazuh.

O comportamento foi analisado como relevante para detecção de utilização de **PowerShell com comando codificado**.

---

### Caso 08 — Execução Encadeada via Command Shell

Foi analisada uma cadeia de processos envolvendo:

```text
PowerShell
    ↓
cmd.exe
    ↓
whoami.exe
```

A telemetria permitiu identificar:

```text
Processo pai:
powershell.exe

Novo processo:
cmd.exe

Command Line:
cmd.exe /c whoami
```

Posteriormente foi identificado o processo:

```text
whoami.exe
```

tendo `cmd.exe` como processo pai.

O caso demonstrou a importância da análise de **process trees** para identificar execução encadeada de comandos.

---

### Caso 09 — Falhas de Autenticação

Foi realizada uma investigação sobre múltiplas falhas de autenticação no **PC-TI**.

Os eventos apresentaram:

```text
Event ID: 4625
Rule ID: 60122
Descrição: Logon Failure - Unknown user or bad password
```

Foram observadas múltiplas tentativas de autenticação em sequência.

Também foi analisado o contexto:

```text
Logon Type: 2
Target User: suporte.ti@lvm.local
Source IP: 127.0.0.1
```

O caso demonstrou a importância do monitoramento de eventos de autenticação para identificar possíveis tentativas de acesso inválido.

---

### Caso 10 — Limpeza de Logs de Segurança

O último cenário simulou uma atividade relacionada à remoção de eventos do Windows Security Log.

Foi identificado:

```text
powershell.exe
    ↓
wevtutil.exe
    ↓
cl Security
```

A linha de comando observada foi:

```text
wevtutil.exe cl Security
```

O evento foi associado ao usuário:

```text
Administrador
```

A atividade é relevante para segurança porque a limpeza do Security Log pode reduzir a visibilidade de atividades anteriores e representar uma tentativa de **Impair Defenses** ou ocultação de evidências.

---

## 📊 Principais eventos analisados

Durante os casos foram utilizados diferentes eventos do Windows.

| Event ID | Descrição         |
| -------- | ----------------- |
| **4624** | Successful Logon  |
| **4625** | Failed Logon      |
| **4688** | Process Creation  |
| **7045** | Service Installed |

A correlação desses eventos permitiu reconstruir diferentes etapas das atividades investigadas.

---

## 🔎 Indicadores analisados

Durante o Threat Hunting foram analisados campos como:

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

Esses campos foram utilizados para determinar:

* Quem executou a atividade.
* Qual endpoint foi afetado.
* Qual processo iniciou a execução.
* Qual processo foi criado.
* Qual comando foi utilizado.
* Qual sessão de logon estava envolvida.
* Qual era o contexto de segurança.
* Qual foi a sequência de execução.

---

## 🧩 MITRE ATT&CK

Os cenários foram relacionados a diferentes técnicas e comportamentos presentes no framework **MITRE ATT&CK**.

Entre as principais técnicas trabalhadas estão:

* **T1059.001 — PowerShell**
* **T1059.003 — Windows Command Shell**
* **T1053.005 — Scheduled Task/Job: Scheduled Task**
* **T1543.003 — Windows Service**
* **T1078 — Valid Accounts**
* **T1087 — Account Discovery**
* **T1082 — System Information Discovery**
* **T1016 — System Network Configuration Discovery**
* **T1562.001 — Impair Defenses**

O mapeamento foi utilizado como referência para contextualizar os comportamentos observados durante as investigações.

---

## 📸 Evidências

As evidências das investigações estão organizadas no diretório:

```text
/evidencias
```

A estrutura contém capturas relacionadas aos diferentes casos:

```text
/evidencias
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

As capturas demonstram, entre outros pontos:

* Eventos do Windows.
* Alertas do Wazuh.
* Processos pai e filhos.
* Command Lines.
* Eventos de autenticação.
* Criação de Scheduled Tasks.
* Criação de serviços.
* Execução de PowerShell.
* Falhas de autenticação.
* Limpeza do Security Log.

---

## 📄 Relatório técnico

O relatório técnico completo está disponível em:

```text
/relatorio
```

O relatório apresenta os casos investigados, hipóteses, evidências, análise de segurança, limitações da telemetria e conclusões de cada investigação.

---

## 📈 Resultados

Ao final do projeto foi possível validar:

* ✅ Investigação de eventos Windows através do Wazuh.
* ✅ Threat Hunting baseado em evidências.
* ✅ Análise de processos pai e filhos.
* ✅ Análise de Command Line.
* ✅ Identificação de usuários envolvidos.
* ✅ Correlação através de Logon IDs.
* ✅ Investigação de autenticações.
* ✅ Investigação de PowerShell.
* ✅ Investigação de Scheduled Tasks.
* ✅ Investigação de Windows Services.
* ✅ Investigação de comandos codificados.
* ✅ Investigação de falhas de autenticação.
* ✅ Investigação de limpeza de logs.
* ✅ Mapeamento para MITRE ATT&CK.
* ✅ Documentação das evidências.
* ✅ Diferenciação entre comportamento suspeito e comprometimento confirmado.

---

## 🧠 Competências desenvolvidas

Durante o projeto foram praticadas competências relacionadas a:

* Threat Hunting
* SOC / Blue Team
* Wazuh
* SIEM
* Windows Event Logs
* Event ID 4624
* Event ID 4625
* Event ID 4688
* Event ID 7045
* PowerShell
* Windows Command Shell
* Process Tree Analysis
* Command-Line Analysis
* Authentication Monitoring
* Persistence Detection
* Scheduled Tasks
* Windows Services
* MITRE ATT&CK
* Threat Detection
* Log Analysis
* Incident Investigation
* Evidence-Based Investigation
* Troubleshooting
* Documentação técnica

---

## 🚀 Próximas evoluções

Como evolução do laboratório, podem ser implementados:

* Criação de regras customizadas no Wazuh.
* Desenvolvimento de novos Use Cases.
* Correlação avançada de eventos.
* Active Response.
* Integração com TheHive.
* Integração com MISP.
* Automação de resposta a incidentes.
* Playbooks de SOC.
* Simulações de ataques mais complexas.
* Detecção baseada em comportamento.
* Implementação de IDS/IPS.
* Integração com outras fontes de telemetria.

---

## 👤 Sobre o projeto

Este projeto faz parte de uma série de laboratórios práticos voltados ao desenvolvimento de competências em **Cybersecurity, Blue Team, SOC, Threat Hunting, Threat Detection e Incident Response**.

O **Projeto 04** representa a evolução do ambiente de monitoramento construído anteriormente, passando da simples coleta de eventos para uma abordagem prática de **investigação e análise de comportamentos potencialmente maliciosos**.

Através dos dez casos investigados, foi possível praticar a identificação, correlação e análise de atividades em endpoints Windows utilizando o Wazuh como plataforma central de investigação.

**Projeto 04 — Threat Hunting e Detecção de Ameaças com Wazuh**


## 📌 Sobre o projeto

Neste projeto foi desenvolvido um laboratório prático de **Threat Hunting, Threat Detection e análise de eventos Windows**, utilizando o **Wazuh SIEM** integrado ao ambiente corporativo simulado da **LVM Technologies**.

O projeto utiliza a infraestrutura construída nos projetos anteriores para simular diferentes comportamentos potencialmente relacionados a ataques contra endpoints Windows.

Foram realizados cenários controlados envolvendo **PowerShell, reconhecimento local e interno, persistência, criação de serviços, execução de comandos, falhas de autenticação e técnicas de evasão**, permitindo investigar como essas atividades aparecem na telemetria coletada pelo Wazuh.

O objetivo principal foi desenvolver uma metodologia prática de investigação baseada em **evidências, correlação de eventos, análise de processos, usuários, sessões e linhas de comando**, evitando classificar uma atividade como maliciosa sem evidências suficientes.

---

## 🎯 Objetivo

O projeto teve como objetivo desenvolver e validar uma metodologia de Threat Hunting capaz de:

* Identificar comportamentos potencialmente suspeitos.
* Investigar atividades em endpoints Windows.
* Correlacionar eventos de segurança.
* Analisar processos pai e filhos.
* Identificar usuários envolvidos.
* Analisar linhas de comando.
* Investigar eventos de autenticação.
* Identificar mecanismos de persistência.
* Correlacionar eventos com técnicas MITRE ATT&CK.
* Avaliar limitações da telemetria.
* Produzir evidências técnicas das investigações.
* Diferenciar atividade legítima, suspeita e comprometimento confirmado.

---

## 🏗️ Ambiente do laboratório

O laboratório utiliza a infraestrutura corporativa virtualizada da **LVM Technologies**, construída sobre **KVM/QEMU**.

### Hosts utilizados

| Host             | Função                        |
| ---------------- | ----------------------------- |
| **DC01**         | Active Directory / DNS        |
| **SEC01**        | Wazuh Server                  |
| **PC-RH**        | Endpoint Windows — RH         |
| **PC-FIN**       | Endpoint Windows — Financeiro |
| **PC-TI**        | Endpoint Windows — TI         |
| **PC-DIRETORIA** | Endpoint Windows — Diretoria  |

### Rede

```text
10.10.10.0/24
```

### Domínio

```text
lvm.local
```

---

## 🔧 Tecnologias utilizadas

* Wazuh
* Windows Event Logs
* Active Directory
* Windows Server
* Windows
* PowerShell
* Windows Command Shell
* Sysmon
* MITRE ATT&CK
* KVM/QEMU
* Ubuntu Linux
* Threat Hunting
* Process Creation Monitoring
* Authentication Monitoring

---

## ⚙️ Metodologia de investigação

As investigações foram realizadas utilizando principalmente eventos coletados pelo Wazuh a partir dos endpoints Windows.

Entre os principais dados analisados estão:

```text
Usuário
    ↓
Logon ID
    ↓
Processo pai
    ↓
Processo filho
    ↓
Command Line
    ↓
Endpoint
    ↓
Evento Windows
    ↓
Técnica MITRE ATT&CK
```

Essa abordagem permitiu reconstruir cadeias de execução e analisar o contexto de cada atividade.

---

## 🧩 Casos investigados

Durante o projeto foram desenvolvidos **10 cenários práticos de Threat Hunting e detecção**.

### Caso 01 — Investigação inicial

Validação da capacidade de monitoramento do ambiente e análise inicial da telemetria dos endpoints.

---

### Caso 02 — Execução de Comandos e Reconhecimento via PowerShell

Investigação realizada no **PC-RH**, envolvendo a conta `barbara.rh`.

Foram analisadas execuções de:

```text
powershell.exe
    ├── whoami.exe
    └── net.exe
            └── net1.exe
```

O caso demonstrou a utilização do **Event ID 4688** para reconstrução de processos pai e filhos.

---

### Caso 03 — Reconhecimento Local via PowerShell

Investigação realizada no **PC-FIN**, envolvendo a conta `lais.fin`.

Foram observadas ferramentas nativas utilizadas para reconhecimento:

```text
powershell.exe
    ├── whoami.exe
    ├── hostname.exe
    ├── ipconfig.exe
    └── net.exe
```

Também foi analisada a execução repetida de `net.exe` em poucos segundos.

---

### Caso 04 — Reconhecimento Interno via PowerShell

Investigação realizada no **PC-TI**, envolvendo a conta `suporte.ti`.

Foram analisados:

```text
powershell.exe
    ├── whoami.exe
    └── nslookup.exe DC01
```

Também foram correlacionados eventos de autenticação `4624` com eventos de criação de processos `4688`.

O caso demonstrou a importância de investigar consultas direcionadas a componentes críticos da infraestrutura, como o controlador de domínio.

---

### Caso 05 — Persistência via Scheduled Task

Foi simulada a criação de uma **Scheduled Task** utilizando:

```text
Nome: LVM-test
Payload: notepad.exe
Trigger: At logon
```

A atividade foi realizada através de:

```text
PowerShell
    ↓
schtasks.exe
    ↓
LVM-test
```

A criação da persistência foi detectada através do **Event ID 4688**.

A execução do payload não foi considerada confirmada pela telemetria disponível.

**MITRE ATT&CK:**

```text
T1053.005 — Scheduled Task/Job: Scheduled Task
```

---

### Caso 06 — Criação de Serviço Windows

Foi simulada a criação do serviço:

```text
LVM-testservice
```

utilizando:

```text
PowerShell
    ↓
sc.exe
    ↓
LVM-testservice
```

Foram correlacionados:

```text
Event ID 4688 — Process Creation
Event ID 7045 — Service Installed
```

O serviço foi configurado para utilizar `notepad.exe` e a conta `LocalSystem`.

**MITRE ATT&CK:**

```text
T1543.003 — Windows Service
```

A atividade foi posteriormente removida e o endpoint restaurado.

---

### Caso 07 — PowerShell Encoded Command

Foi realizada uma simulação de execução de PowerShell utilizando o parâmetro:

```text
powershell.exe -enc
```

A telemetria do Wazuh registrou a linha de comando contendo o conteúdo codificado.

Exemplo observado:

```text
powershell.exe -enc ZQBjAGgAbwAgAEwAVgBNADcA
```

A investigação demonstrou que a atividade podia ser identificada através do **Event ID 4688**, mesmo sem a decodificação automática do conteúdo pelo Wazuh.

O comportamento foi analisado como relevante para detecção de utilização de **PowerShell com comando codificado**.

---

### Caso 08 — Execução Encadeada via Command Shell

Foi analisada uma cadeia de processos envolvendo:

```text
PowerShell
    ↓
cmd.exe
    ↓
whoami.exe
```

A telemetria permitiu identificar:

```text
Processo pai:
powershell.exe

Novo processo:
cmd.exe

Command Line:
cmd.exe /c whoami
```

Posteriormente foi identificado o processo:

```text
whoami.exe
```

tendo `cmd.exe` como processo pai.

O caso demonstrou a importância da análise de **process trees** para identificar execução encadeada de comandos.

---

### Caso 09 — Falhas de Autenticação

Foi realizada uma investigação sobre múltiplas falhas de autenticação no **PC-TI**.

Os eventos apresentaram:

```text
Event ID: 4625
Rule ID: 60122
Descrição: Logon Failure - Unknown user or bad password
```

Foram observadas múltiplas tentativas de autenticação em sequência.

Também foi analisado o contexto:

```text
Logon Type: 2
Target User: suporte.ti@lvm.local
Source IP: 127.0.0.1
```

O caso demonstrou a importância do monitoramento de eventos de autenticação para identificar possíveis tentativas de acesso inválido.

---

### Caso 10 — Limpeza de Logs de Segurança

O último cenário simulou uma atividade relacionada à remoção de eventos do Windows Security Log.

Foi identificado:

```text
powershell.exe
    ↓
wevtutil.exe
    ↓
cl Security
```

A linha de comando observada foi:

```text
wevtutil.exe cl Security
```

O evento foi associado ao usuário:

```text
Administrador
```

A atividade é relevante para segurança porque a limpeza do Security Log pode reduzir a visibilidade de atividades anteriores e representar uma tentativa de **Impair Defenses** ou ocultação de evidências.

---

## 📊 Principais eventos analisados

Durante os casos foram utilizados diferentes eventos do Windows.

| Event ID | Descrição         |
| -------- | ----------------- |
| **4624** | Successful Logon  |
| **4625** | Failed Logon      |
| **4688** | Process Creation  |
| **7045** | Service Installed |

A correlação desses eventos permitiu reconstruir diferentes etapas das atividades investigadas.

---

## 🔎 Indicadores analisados

Durante o Threat Hunting foram analisados campos como:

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

Esses campos foram utilizados para determinar:

* Quem executou a atividade.
* Qual endpoint foi afetado.
* Qual processo iniciou a execução.
* Qual processo foi criado.
* Qual comando foi utilizado.
* Qual sessão de logon estava envolvida.
* Qual era o contexto de segurança.
* Qual foi a sequência de execução.

---

## 🧩 MITRE ATT&CK

Os cenários foram relacionados a diferentes técnicas e comportamentos presentes no framework **MITRE ATT&CK**.

Entre as principais técnicas trabalhadas estão:

* **T1059.001 — PowerShell**
* **T1059.003 — Windows Command Shell**
* **T1053.005 — Scheduled Task/Job: Scheduled Task**
* **T1543.003 — Windows Service**
* **T1078 — Valid Accounts**
* **T1087 — Account Discovery**
* **T1082 — System Information Discovery**
* **T1016 — System Network Configuration Discovery**
* **T1562.001 — Impair Defenses**

O mapeamento foi utilizado como referência para contextualizar os comportamentos observados durante as investigações.

---

## 📸 Evidências

As evidências das investigações estão organizadas no diretório:

```text
/evidencias
```

A estrutura contém capturas relacionadas aos diferentes casos:

```text
/evidencias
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

As capturas demonstram, entre outros pontos:

* Eventos do Windows.
* Alertas do Wazuh.
* Processos pai e filhos.
* Command Lines.
* Eventos de autenticação.
* Criação de Scheduled Tasks.
* Criação de serviços.
* Execução de PowerShell.
* Falhas de autenticação.
* Limpeza do Security Log.

---

## 📄 Relatório técnico

O relatório técnico completo está disponível em:

```text
/relatorio
```

O relatório apresenta os casos investigados, hipóteses, evidências, análise de segurança, limitações da telemetria e conclusões de cada investigação.

---

## 📈 Resultados

Ao final do projeto foi possível validar:

* ✅ Investigação de eventos Windows através do Wazuh.
* ✅ Threat Hunting baseado em evidências.
* ✅ Análise de processos pai e filhos.
* ✅ Análise de Command Line.
* ✅ Identificação de usuários envolvidos.
* ✅ Correlação através de Logon IDs.
* ✅ Investigação de autenticações.
* ✅ Investigação de PowerShell.
* ✅ Investigação de Scheduled Tasks.
* ✅ Investigação de Windows Services.
* ✅ Investigação de comandos codificados.
* ✅ Investigação de falhas de autenticação.
* ✅ Investigação de limpeza de logs.
* ✅ Mapeamento para MITRE ATT&CK.
* ✅ Documentação das evidências.
* ✅ Diferenciação entre comportamento suspeito e comprometimento confirmado.

---

## 🧠 Competências desenvolvidas

Durante o projeto foram praticadas competências relacionadas a:

* Threat Hunting
* SOC / Blue Team
* Wazuh
* SIEM
* Windows Event Logs
* Event ID 4624
* Event ID 4625
* Event ID 4688
* Event ID 7045
* PowerShell
* Windows Command Shell
* Process Tree Analysis
* Command-Line Analysis
* Authentication Monitoring
* Persistence Detection
* Scheduled Tasks
* Windows Services
* MITRE ATT&CK
* Threat Detection
* Log Analysis
* Incident Investigation
* Evidence-Based Investigation
* Troubleshooting
* Documentação técnica

---

## 🚀 Próximas evoluções

Como evolução do laboratório, podem ser implementados:

* Criação de regras customizadas no Wazuh.
* Desenvolvimento de novos Use Cases.
* Correlação avançada de eventos.
* Active Response.
* Integração com TheHive.
* Integração com MISP.
* Automação de resposta a incidentes.
* Playbooks de SOC.
* Simulações de ataques mais complexas.
* Detecção baseada em comportamento.
* Implementação de IDS/IPS.
* Integração com outras fontes de telemetria.

---

## 👤 Sobre o projeto

Este projeto faz parte de uma série de laboratórios práticos voltados ao desenvolvimento de competências em **Cybersecurity, Blue Team, SOC, Threat Hunting, Threat Detection e Incident Response**.

O **Projeto 04** representa a evolução do ambiente de monitoramento construído anteriormente, passando da simples coleta de eventos para uma abordagem prática de **investigação e análise de comportamentos potencialmente maliciosos**.

Através dos dez casos investigados, foi possível praticar a identificação, correlação e análise de atividades em endpoints Windows utilizando o Wazuh como plataforma central de investigação.

**Projeto 04 — Threat Hunting e Detecção de Ameaças com Wazuh**


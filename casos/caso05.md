# Caso 05 — Persistência via Scheduled Task

## 1. Contexto

Durante a atividade de **Threat Hunting** no ambiente da **LVM Technologies**, foi realizada uma simulação controlada de persistência em Windows através do **Task Scheduler**.

A atividade foi executada no endpoint **PC-TI** (`10.10.10.22`) utilizando a conta de domínio **`suporte.ti`**.

O objetivo foi analisar a criação de uma tarefa agendada capaz de executar automaticamente um programa durante o logon e verificar quais evidências dessa atividade estavam disponíveis no **Wazuh SIEM**.

A atividade foi realizada exclusivamente para fins de treinamento em ambiente controlado.

---

## 2. Hipótese de Investigação

A hipótese analisada foi a possibilidade de uma conta de usuário criar uma **Scheduled Task** para estabelecer persistência no endpoint.

Scheduled Tasks podem ser utilizadas legitimamente para automação e administração de sistemas, mas também podem ser abusadas por invasores para executar programas automaticamente após determinados eventos.

Neste caso, foi utilizado o `notepad.exe` como payload benigno, evitando a utilização de malware real.

---

## 3. Objetivos

* Simular persistência através do Task Scheduler.
* Criar uma Scheduled Task utilizando uma conta de domínio.
* Monitorar a criação dos processos envolvidos.
* Identificar o usuário responsável pela atividade.
* Identificar o processo pai e o processo filho.
* Analisar a linha de comando.
* Validar a visibilidade da atividade no Wazuh.
* Investigar a tentativa de execução da tarefa.
* Remover a persistência após o teste.
* Documentar as evidências encontradas.

---

## 4. Ambiente Investigado

| Campo              | Informação    |
| ------------------ | ------------- |
| Endpoint           | `PC-TI`       |
| IP                 | `10.10.10.22` |
| Domínio            | `lvm.local`   |
| Usuário            | `suporte.ti`  |
| SIEM               | Wazuh         |
| Event ID principal | `4688`        |
| Técnica MITRE      | `T1053.005`   |

---

## 5. Cenário Simulado

A atividade seguiu a seguinte cadeia:

```text
suporte.ti
     │
     ▼
PowerShell
     │
     ▼
schtasks.exe
     │
     ▼
Scheduled Task
     │
     ├── Nome: LVM-test
     ├── Payload: notepad.exe
     └── Trigger: At logon
```

O objetivo foi reproduzir uma técnica de persistência utilizando somente ferramentas nativas do Windows.

---

## 6. Criação da Scheduled Task

A tarefa foi criada utilizando:

```powershell
schtasks /create /tn LVM-test /tr notepad.exe /sc onlogon
```

A configuração foi posteriormente validada através de:

```powershell
schtasks /query /tn LVM-test /fo LIST /v
```

A consulta permitiu verificar:

* nome da tarefa;
* programa configurado;
* tipo de acionamento;
* configuração da tarefa;
* demais parâmetros registrados pelo Task Scheduler.

---

## 7. Evidência de Criação do Processo

Durante a criação da tarefa, o Windows registrou um **Event ID 4688**, correspondente à criação de um novo processo.

O evento analisado apresentou:

```text
Usuário:
suporte.ti

Domínio:
LVM

Endpoint:
PC-TI.lvm.local

Processo pai:
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

Novo processo:
C:\Windows\System32\schtasks.exe
```

A linha de comando registrada foi:

```text
"C:\Windows\system32\schtasks.exe" /create /tn LVM-test /tr notepad.exe /sc onlogon
```

Essa evidência permitiu reconstruir a ação realizada pelo usuário.

---

## 8. Análise do Event ID 4688

O Event ID `4688` foi utilizado para identificar a cadeia de execução:

```text
suporte.ti
     ↓
powershell.exe
     ↓
schtasks.exe
```

Os principais campos utilizados durante a investigação foram:

```text
subjectUserName
subjectDomainName
parentProcessName
newProcessName
commandLine
processId
newProcessId
```

A presença da **Command Line** foi particularmente importante, pois permitiu identificar:

```text
/create
/tn LVM-test
/tr notepad.exe
/sc onlogon
```

Dessa forma, foi possível determinar que o processo `schtasks.exe` estava sendo utilizado para criar uma tarefa chamada `LVM-test`, configurada para executar `notepad.exe` durante o logon.

---

## 9. Relação com Persistência

A configuração:

```text
/sc onlogon
```

faz com que a tarefa seja acionada durante o logon.

Esse comportamento pode ser utilizado para automatizar aplicações legítimas, mas também pode ser abusado como mecanismo de persistência.

Neste laboratório:

```text
Payload:
notepad.exe
```

foi utilizado apenas como um programa benigno para demonstrar a técnica.

Não houve utilização de malware ou payload malicioso real.

---

## 10. Tentativa de Execução

Após a criação da tarefa, foi realizada uma tentativa de execução manual:

```powershell
schtasks /run /tn LVM-test
```

Entretanto, não foi encontrada na telemetria disponível do Wazuh uma evidência conclusiva da criação do processo `notepad.exe` como resultado dessa execução.

Portanto, a investigação não considera a execução do payload confirmada.

### Resultado observado

```text
Criação da Scheduled Task:
CONFIRMADA

Criação de schtasks.exe:
CONFIRMADA

Configuração da tarefa:
CONFIRMADA

Execução efetiva do notepad.exe:
NÃO CONFIRMADA
```

Essa distinção é importante para evitar conclusões além das evidências disponíveis.

---

## 11. Limitação de Visibilidade

Embora o Event ID `4688` tenha permitido identificar a criação da tarefa através do `schtasks.exe`, a telemetria analisada não forneceu evidência suficiente para confirmar a execução posterior do `notepad.exe`.

Isso demonstra uma limitação importante de investigações baseadas exclusivamente em **Process Creation**.

Para aumentar a visibilidade em um ambiente real, seria interessante correlacionar os eventos de criação de processos com:

* Task Scheduler Operational Logs;
* novos eventos `4688`;
* eventos de logon `4624`;
* processos filhos;
* Sysmon;
* telemetria adicional do endpoint;
* eventos relacionados ao Task Scheduler coletados pelo SIEM.

---

## 12. Avaliação de Risco

### Classificação

**Suspeito / Requer investigação adicional**

### Fatores relevantes

* Conta de domínio utilizada para criar a tarefa;
* execução através do PowerShell;
* utilização do `schtasks.exe`;
* criação de uma tarefa persistente;
* configuração `onlogon`;
* payload configurado explicitamente;
* Command Line disponível no Event ID `4688`.

### Fatores que limitam a conclusão

* payload utilizado foi benigno;
* atividade foi realizada de forma autorizada;
* execução do `notepad.exe` não foi confirmada pela telemetria disponível;
* não foram observadas outras ações maliciosas associadas ao caso.

---

## 13. MITRE ATT&CK

### Tática

**Persistence**

### Técnica

**T1053 — Scheduled Task/Job**

### Subtécnica

**T1053.005 — Scheduled Task**

A técnica descreve o abuso de tarefas agendadas para executar comandos ou programas automaticamente em determinados momentos ou eventos.

Neste laboratório, a técnica foi reproduzida de maneira controlada utilizando `notepad.exe`.

---

## 14. Evidências

As evidências foram organizadas no diretório:

```text
evidencias/caso05/
```

### Evidência 01 — Criação da Scheduled Task

```text
01-task-creation.png
```

Demonstra o Event ID `4688` contendo a execução de `schtasks.exe`, o usuário `suporte.ti`, o processo pai PowerShell e a Command Line utilizada.

### Evidência 02 — Configuração da tarefa

```text
02-task-configuration.png
```

Demonstra a existência da tarefa `LVM-test`, o payload `notepad.exe` e o trigger configurado para `At logon`.

### Evidência 03 — Tentativa de execução

```text
03-execution-attempt.png
```

Demonstra a tentativa de execução manual da tarefa.

A ausência de um evento conclusivo de criação do `notepad.exe` foi registrada como uma limitação da telemetria.

### Evidência 04 — Remoção da tarefa

```text
04-task-removal.png
```

Demonstra a remoção da tarefa após a conclusão do teste.

---

## 15. Remoção da Persistência

Após a conclusão da investigação, a tarefa foi removida utilizando:

```powershell
schtasks /delete /tn LVM-test /f
```

A remoção foi realizada para restaurar o endpoint ao estado anterior ao teste e evitar que a persistência permanecesse configurada no laboratório.

---

## 16. Competências Praticadas

Este caso permitiu praticar:

* Windows Event Logging;
* Event ID `4688`;
* Wazuh SIEM;
* Process Creation Monitoring;
* PowerShell Telemetry;
* Scheduled Tasks;
* Threat Hunting;
* Process Tree Analysis;
* Command-Line Analysis;
* MITRE ATT&CK;
* Investigação baseada em evidências;
* Análise de limitações de telemetria.

---

## 17. Resultado do Caso

```text
Endpoint: PC-TI
IP: 10.10.10.22
Usuário: suporte.ti

Scheduled Task:
LVM-test

Payload:
notepad.exe

Trigger:
At logon

Event ID:
4688

MITRE:
T1053.005

Criação da tarefa:
CONFIRMADA

Execução do payload:
NÃO CONFIRMADA

Persistência removida:
SIM
```

---

## 18. Conclusão

O Caso 05 demonstrou a criação controlada de uma **Scheduled Task** como mecanismo de persistência em um endpoint Windows.

A investigação permitiu identificar a cadeia:

```text
Usuário
   ↓
PowerShell
   ↓
schtasks.exe
   ↓
Scheduled Task
   ↓
notepad.exe
```

O Event ID `4688` forneceu informações suficientes para identificar o usuário responsável, o processo pai, o processo utilizado para criação da tarefa e a Command Line completa.

A configuração da tarefa também foi validada diretamente no endpoint, permitindo confirmar o nome, payload e gatilho configurados.

A tentativa de execução manual foi realizada, porém a criação do processo `notepad.exe` não foi confirmada pela telemetria disponível no Wazuh. Por esse motivo, o caso diferencia explicitamente a **criação confirmada da persistência** da **execução não confirmada do payload**.

Após a investigação, a tarefa foi removida e o endpoint restaurado ao estado original.

**Status:** Concluído

**Resultado:** Persistência via Scheduled Task criada e detectada com sucesso; execução do payload não confirmada pela telemetria disponível.


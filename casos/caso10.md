# Caso 10 — Limpeza do Security Log / Defense Evasion

## Objetivo

Investigar uma atividade controlada de execução do utilitário `wevtutil.exe` com o objetivo de limpar o log **Security** do Windows.

O objetivo deste caso foi demonstrar como uma atividade de possível **Defense Evasion** pode ser identificada através da telemetria de criação de processos e analisada no Wazuh.

A investigação também buscou diferenciar entre a **execução do comando de limpeza** e a confirmação efetiva da limpeza através de eventos específicos, mantendo a análise baseada somente nas evidências disponíveis.

---

## Cenário

A atividade foi realizada de forma controlada no endpoint **PC-TI**, pertencente ao laboratório **LVM Technologies**.

O usuário **Administrador** executou o comando:

```powershell
wevtutil.exe cl Security
```

O comando utiliza o utilitário nativo `wevtutil.exe` para limpar o log **Security** do Windows.

A atividade foi executada intencionalmente no laboratório para gerar telemetria e permitir sua investigação através do Wazuh.

---

## Ambiente

* Host: `PC-TI`
* Endereço IP: `10.10.10.22`
* Domínio: `LVM`
* Sistema Operacional: Windows
* Usuário responsável: `Administrador`
* SIEM: Wazuh
* Evento observado: `4688`
* Processo: `wevtutil.exe`
* Processo pai: `powershell.exe`

---

## Execução

A atividade foi realizada através do PowerShell utilizando:

```powershell
wevtutil.exe cl Security
```

O comando possui a seguinte estrutura:

```text
wevtutil.exe
     │
     └── cl Security
```

Onde `cl` corresponde à operação de limpeza do log especificado.

Neste caso, o log alvo foi:

```text
Security
```

---

## Evento Observado

A execução do comando foi registrada pelo Windows através do:

### Event ID 4688 — Process Creation

O evento apresentou:

```text
Usuário:
LVM\Administrador

Processo pai:
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

Novo processo:
C:\Windows\System32\wevtutil.exe

Command Line:
"C:\Windows\system32\wevtutil.exe" cl Security

Host:
PC-TI.lvm.local

Logon ID:
0x122a9f
```

O Event ID `4688` permitiu identificar o processo utilizado para realizar a atividade e reconstruir a relação entre o PowerShell e o `wevtutil.exe`.

---

## Regra do Wazuh

A detecção foi baseada na telemetria de criação de processos coletada pelo Wazuh.

A informação mais relevante para a investigação foi a linha de comando:

```text
wevtutil.exe cl Security
```

Essa informação permitiu determinar que o processo executado possuía como objetivo a limpeza do log Security.

---

## Investigação

Durante a investigação foram utilizados filtros no Wazuh para localizar a atividade.

### Busca pelo Event ID 4688

```text
manager.name:lvm AND agent.name:PC-TI AND data.win.system.eventID:4688
```

### Busca pelo `wevtutil.exe`

```text
manager.name:lvm AND agent.name:PC-TI AND data.win.eventdata.newProcessName:*wevtutil.exe*
```

### Busca pela linha de comando

```text
manager.name:lvm AND agent.name:PC-TI AND data.win.eventdata.commandLine:*cl*Security*
```

Esses filtros permitiram localizar a execução do processo e analisar os detalhes associados à atividade.

---

## Correlação da Atividade

A sequência observada foi:

```text
Administrador
      │
      ▼
PowerShell
      │
      ▼
wevtutil.exe
      │
      ▼
cl Security
      │
      ▼
Tentativa de limpeza do Security Log
```

Através do Event ID `4688`, foi possível identificar:

* Usuário responsável;
* Processo pai;
* Processo executado;
* Linha de comando;
* Endpoint;
* Logon ID;
* Contexto de segurança.

---

## Análise de Segurança

A limpeza do Security Log é uma atividade de alta relevância para segurança defensiva.

Em um ambiente comprometido, um atacante pode tentar remover registros para dificultar a reconstrução de atividades anteriores e reduzir a quantidade de evidências disponíveis para investigação.

A execução de:

```text
wevtutil.exe cl Security
```

é, portanto, um indicador relevante de possível tentativa de **Defense Evasion**.

Entretanto, o contexto deve sempre ser considerado.

Administradores legítimos também podem executar operações relacionadas a logs durante atividades de manutenção ou troubleshooting.

Neste laboratório, a execução foi autorizada e realizada propositalmente para fins de investigação.

---

## Limitação da Telemetria

Durante a investigação foi identificado o evento:

```text
Event ID: 4688
```

contendo a execução:

```text
wevtutil.exe cl Security
```

Entretanto, **não foi observada no Wazuh uma evidência adicional conclusiva do Event ID 1102 confirmando a limpeza do Security Log**.

Por esse motivo, o caso não afirma que o evento `1102` foi coletado.

A conclusão foi baseada exclusivamente na evidência disponível:

```text
PowerShell
    ↓
wevtutil.exe
    ↓
cl Security
```

Essa distinção é importante para manter a investigação tecnicamente correta e evitar conclusões que não sejam sustentadas pela telemetria.

---

## MITRE ATT&CK

### Técnica Principal

**T1070.001 — Clear Windows Event Logs**

### Tática

**Defense Evasion**

A técnica descreve a limpeza dos logs de eventos do Windows com o objetivo de dificultar a análise e investigação de atividades realizadas anteriormente.

A atividade observada no laboratório apresentou características compatíveis com essa técnica.

---

## Evidências

As evidências deste caso encontram-se em:

```text
evidencias/caso10/
```

Arquivos:

```text
01-wevtutil-security-log-clear.png
02-wevtutil-details.png
```

### Evidência 01 — Execução do wevtutil

Demonstra o evento `4688` contendo a execução:

```text
"C:\Windows\system32\wevtutil.exe" cl Security
```

A evidência permite identificar o processo pai, o processo executado e a linha de comando.

### Evidência 02 — Detalhes do Evento

Demonstra os principais campos utilizados durante a investigação:

```text
Usuário: Administrador
Domínio: LVM
Processo pai: powershell.exe
Novo processo: wevtutil.exe
Command Line: wevtutil.exe cl Security
Logon ID: 0x122a9f
```

---

## Resultado

Foi possível identificar:

* Computador afetado;
* Endereço IP;
* Usuário responsável;
* Processo pai;
* Processo executado;
* Linha de comando;
* Logon ID;
* Log Security como alvo da operação;
* Técnica MITRE ATT&CK relacionada;
* Indicador compatível com Defense Evasion.

A atividade foi detectada através da telemetria de **Process Creation — Event ID 4688**.

---

## Classificação

```text
Classificação: Suspeito / Requer investigação
Severidade: Alta relevância para Threat Hunting
Endpoint: PC-TI
IP: 10.10.10.22
Usuário: Administrador
Event ID: 4688
Técnica: T1070.001
```

A atividade foi realizada de forma autorizada no laboratório e não representa um incidente real.

---

## Conclusão

O Caso 10 demonstrou como o monitoramento de criação de processos pode identificar uma atividade potencialmente relacionada à **Defense Evasion** em ambientes Windows.

A correlação entre:

```text
Administrador
      ↓
PowerShell
      ↓
wevtutil.exe
      ↓
cl Security
```

permitiu identificar que o usuário executou uma operação destinada à limpeza do log Security.

O Event ID `4688` forneceu informações suficientes para identificar o processo, o usuário, o processo pai e a linha de comando utilizada.

Embora a execução do `wevtutil.exe cl Security` seja compatível com a limpeza do log, **não foi observado um Event ID 1102 no Wazuh que permitisse confirmar adicionalmente a operação através dessa evidência específica**.

O caso demonstra, portanto, a importância de analisar não apenas o processo executado, mas também a linha de comando, o contexto do usuário e os eventos complementares disponíveis no SIEM.

---

**Status:** Concluído

**Ambiente:** Laboratório controlado

**Resultado:** Atividade detectada, analisada e classificada com base na telemetria disponível.

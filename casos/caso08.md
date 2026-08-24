# Caso 08 — Encadeamento de Processos via PowerShell e CMD

## Objetivo

Investigar uma atividade controlada de execução encadeada de processos no endpoint **PC-TI**, utilizando o PowerShell para iniciar o `cmd.exe`, que posteriormente executou o utilitário nativo `whoami.exe`.

O objetivo deste caso foi demonstrar como o **Windows Event ID 4688** e a telemetria do **Wazuh** podem ser utilizados para reconstruir uma cadeia de processos e identificar o usuário responsável pela atividade.

---

## Cenário

A atividade foi realizada de forma controlada no endpoint **PC-TI**, pertencente ao laboratório **LVM Technologies**.

A execução utilizou ferramentas nativas do Windows para produzir uma cadeia de processos observável pelo Wazuh.

A atividade analisada foi:

```text
PowerShell
    ↓
cmd.exe /c whoami
    ↓
whoami.exe
```

O objetivo foi estudar a relação entre processo pai, processo filho, usuário e linha de comando.

---

## Ambiente

* **Host:** PC-TI
* **Endereço IP:** `10.10.10.22`
* **Domínio:** `LVM`
* **Usuário:** `suporte.ti`
* **SIEM:** Wazuh
* **Evento principal:** Windows Event ID `4688`
* **Canal:** Security

---

## Hipótese de Investigação

A hipótese analisada foi a possibilidade de um usuário executar comandos através de diferentes interpretadores do Windows, criando uma cadeia de processos que poderia ser relevante para **Threat Hunting**.

O encadeamento de processos pode ocorrer em atividades administrativas legítimas, automação e troubleshooting, mas também pode aparecer em técnicas de execução utilizadas durante uma intrusão.

Neste laboratório, a atividade foi executada intencionalmente e de forma controlada.

---

## Evidência 01 — Execução do cmd.exe

O primeiro evento analisado registrou a criação do processo:

```text
C:\Windows\System32\cmd.exe
```

O evento apresentou:

```text
Event ID: 4688
Usuário: LVM\suporte.ti
Endpoint: PC-TI
IP: 10.10.10.22

Processo pai:
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

Novo processo:
C:\Windows\System32\cmd.exe

Command Line:
"C:\Windows\system32\cmd.exe" /c whoami
```

Esse evento demonstra que uma sessão do PowerShell iniciou o `cmd.exe` utilizando o parâmetro `/c`.

A linha de comando indica que o `cmd.exe` foi utilizado para executar o comando:

```text
whoami
```

**Evidência:** `01-powershell-cmd.png`

---

## Evidência 02 — Execução do whoami.exe

Na sequência, foi identificado um segundo evento de criação de processo:

```text
C:\Windows\System32\whoami.exe
```

O evento apresentou:

```text
Event ID: 4688
Usuário: LVM\suporte.ti
Endpoint: PC-TI
IP: 10.10.10.22

Processo pai:
C:\Windows\System32\cmd.exe

Novo processo:
C:\Windows\System32\whoami.exe

Command Line:
whoami
```

O evento demonstra que o `whoami.exe` foi iniciado pelo `cmd.exe`.

Essa evidência permite confirmar a relação entre os processos utilizando os campos `parentProcessName` e `newProcessName`.

**Evidência:** `02-cmd-whoami.png`

---

## Correlação dos Eventos

A análise dos dois eventos permitiu reconstruir a seguinte cadeia:

```text
LVM\suporte.ti
        │
        ▼
powershell.exe
        │
        ▼
cmd.exe /c whoami
        │
        ▼
whoami.exe
```

A relação entre os processos foi confirmada através dos eventos **4688** registrados no Windows Security Log e coletados pelo Wazuh.

Os eventos apresentaram o mesmo:

```text
Usuário: suporte.ti
Logon ID: 0xabfbc
Endpoint: PC-TI
IP: 10.10.10.22
```

Essa correlação permitiu demonstrar que os processos pertenciam ao mesmo contexto de execução analisado.

---

## Análise de Segurança

A execução de `cmd.exe` a partir do PowerShell não representa, isoladamente, comportamento malicioso.

Da mesma forma, o `whoami.exe` é uma ferramenta nativa do Windows utilizada para identificar o contexto da conta atualmente utilizada.

Entretanto, a cadeia:

```text
PowerShell → CMD → whoami.exe
```

é relevante para Threat Hunting porque demonstra uma forma de encadeamento de interpretadores e ferramentas nativas do sistema.

Em um ambiente comprometido, cadeias semelhantes podem aparecer durante atividades de execução de comandos, descoberta de informações ou pós-exploração.

Neste caso específico, não foram identificadas evidências suficientes para classificar a atividade como comprometimento confirmado.

---

## Limitações

A investigação foi baseada principalmente nos eventos **Event ID 4688** disponíveis no Wazuh.

Esses eventos permitiram identificar:

* Usuário;
* Endpoint;
* Processo pai;
* Processo filho;
* Linha de comando;
* Logon ID;
* Identificadores dos processos.

Entretanto, a existência dessa cadeia de processos não permite determinar, isoladamente, a intenção do usuário.

Por isso, a atividade deve ser analisada em conjunto com outros indicadores durante uma investigação real.

---

## Avaliação de Risco

### Classificação

**Suspeito / Relevante para Threat Hunting**

### Severidade

**Baixa a Média**

### Justificativa

Os fatores relevantes foram:

* execução de `cmd.exe` através do PowerShell;
* execução posterior de `whoami.exe`;
* existência de uma cadeia pai/filho claramente identificável;
* utilização de ferramentas nativas do Windows.

Por outro lado:

* não foi identificado malware;
* não houve evidência de persistência;
* não houve evidência de elevação de privilégio;
* não houve evidência de exfiltração;
* a atividade foi realizada de forma controlada no laboratório.

---

## MITRE ATT&CK

A atividade apresenta relação conceitual com técnicas de execução através de interpretadores de comandos, especialmente:

### T1059 — Command and Scripting Interpreter

O caso demonstra a utilização de:

```text
PowerShell
    ↓
Windows Command Shell
```

A atividade pode ser relacionada às seguintes subtécnicas:

* **T1059.001 — PowerShell**
* **T1059.003 — Windows Command Shell**

A execução do `whoami.exe` também representa uma atividade de descoberta de contexto do usuário, embora o presente caso esteja focado principalmente na cadeia de execução dos processos.

---

## Investigação no Wazuh

Os eventos foram localizados utilizando filtros direcionados ao endpoint e ao Event ID `4688`.

### Busca pelo cmd.exe

```text
agent.name:PC-TI AND data.win.system.eventID:4688 AND data.win.eventdata.newProcessName:*cmd.exe*
```

### Busca pelo whoami.exe

```text
agent.name:PC-TI AND data.win.system.eventID:4688 AND data.win.eventdata.newProcessName:*whoami.exe*
```

Esses filtros permitiram localizar as duas etapas principais da cadeia de processos.

---

## Evidências

As evidências deste caso encontram-se em:

```text
evidencias/caso08/
```

Arquivos:

```text
01-powershell-cmd.png
02-cmd-whoami.png
```

### Evidência 01

Demonstra:

```text
PowerShell → cmd.exe
```

com a linha de comando:

```text
cmd.exe /c whoami
```

### Evidência 02

Demonstra:

```text
cmd.exe → whoami.exe
```

com a linha de comando:

```text
whoami
```

As duas evidências, quando analisadas em conjunto, permitem reconstruir a cadeia completa de execução.

---

## Resultado

Foi possível identificar:

* Computador afetado;
* Endereço IP;
* Usuário responsável;
* Logon ID;
* Processo pai;
* Processos filhos;
* Linha de comando;
* Relação entre os processos;
* Event ID `4688`;
* Técnicas relacionadas ao MITRE ATT&CK.

A investigação demonstrou com sucesso a capacidade do Wazuh de fornecer telemetria suficiente para reconstruir uma cadeia de processos Windows.

---

## Conclusão

O Caso 08 demonstrou como o **Windows Event ID 4688** pode ser utilizado para investigar e reconstruir uma cadeia de execução envolvendo diferentes interpretadores de comandos.

A correlação dos eventos permitiu identificar a sequência:

```text
LVM\suporte.ti
        ↓
PowerShell
        ↓
cmd.exe /c whoami
        ↓
whoami.exe
```

A análise dos campos `parentProcessName`, `newProcessName`, `commandLine`, `subjectUserName` e `subjectLogonId` permitiu estabelecer a relação entre os processos e o usuário responsável pela atividade.

Embora o comportamento seja compatível com atividades legítimas de administração e troubleshooting, a cadeia também é relevante para Threat Hunting por demonstrar execução encadeada de ferramentas nativas do Windows.

Não foram encontradas evidências suficientes para confirmar comprometimento do endpoint.

O caso foi encerrado após a coleta das evidências e análise da cadeia de processos.

---

**Status:** Concluído

**Ambiente:** Laboratório controlado

**Resultado:** Cadeia de processos detectada, correlacionada e investigada com sucesso.

# Caso 07 — PowerShell com Comando Codificado

## Objetivo

Investigar uma atividade controlada de execução do **PowerShell utilizando o parâmetro ****`-EncodedCommand`**** (****`-enc`****)** no endpoint **PC-TI**.

O objetivo deste caso é demonstrar como o Windows registra a criação do processo e como o Wazuh permite identificar o uso de comandos PowerShell codificados durante uma investigação de Threat Hunting.

A atividade foi realizada de forma controlada e utilizando um comando benigno, exclusivamente para fins de aprendizado.

---

## Cenário

A atividade foi realizada no endpoint **PC-TI**, pertencente ao laboratório **LVM Technologies**.

A conta de domínio **`suporte.ti`** executou o PowerShell utilizando o parâmetro `-enc`, que permite fornecer o comando PowerShell em formato codificado.

O conteúdo utilizado no laboratório foi benigno:

```text
echo LVM7
```

O objetivo foi gerar telemetria real no Windows e validar sua coleta pelo Wazuh.

---

## Ambiente

| Item                | Informação                |
| ------------------- | ------------------------- |
| Host                | `PC-TI`                   |
| Endereço IP         | `10.10.10.22`             |
| Domínio             | `LVM`                     |
| Usuário responsável | `suporte.ti`              |
| SIEM                | Wazuh                     |
| Evento principal    | `4688 — Process Creation` |
| Processo            | `powershell.exe`          |
| Parâmetro observado | `-enc`                    |
| Comando utilizado   | `echo LVM7`               |

---

## Execução

A atividade foi executada utilizando o PowerShell com o parâmetro:

```powershell
powershell.exe -enc ZQBjAGgAbwAgAEwAVgBNADcA
```

O comando codificado corresponde ao conteúdo benigno utilizado no laboratório:

```text
echo LVM7
```

Após a execução, o PowerShell apresentou o resultado esperado:

```text
LVM7
```

A execução foi realizada intencionalmente para produzir um evento de criação de processo no Windows.

---

## Evento Observado

### Event ID 4688 — Process Creation

O Windows Security Log registrou a criação de um novo processo PowerShell.

Principais informações observadas:

```text
Event ID:          4688
Host:              PC-TI.lvm.local
IP:                10.10.10.22
Usuário:           LVM\suporte.ti
Processo pai:      powershell.exe
Novo processo:     powershell.exe
Logon ID:          0xabfbc
```

A linha de comando registrada foi:

```text
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -enc ZQBjAGgAbwAgAEwAVgBNADcA
```

O evento demonstrou que o PowerShell foi executado utilizando o parâmetro `-enc`, abreviação de `-EncodedCommand`.

---

## Detecção no Wazuh

O evento foi coletado pelo agente do Wazuh instalado no endpoint `PC-TI`.

Informações identificadas no alerta:

```text
Agent ID:          006
Agent Name:        PC-TI
Agent IP:          10.10.10.22
Event ID:          4688
User:              suporte.ti
```

A presença do parâmetro:

```text
-enc
```

na `commandLine` permitiu identificar o uso de um comando PowerShell fornecido em formato codificado.

---

## Relação entre os Processos

A relação observada no evento foi:

```text
suporte.ti
      │
      ▼
powershell.exe
      │
      ▼
powershell.exe -enc <Base64>
      │
      ▼
Comando benigno
      │
      ▼
echo LVM7
```

Os campos `parentProcessName` e `newProcessName` demonstraram que o processo PowerShell iniciou uma nova instância do próprio PowerShell.

Essa informação é relevante para a análise de execução de comandos e reconstrução da cadeia de processos.

---

## Análise de Segurança

O parâmetro `-EncodedCommand` permite que comandos sejam fornecidos ao PowerShell em formato Base64.

Essa característica pode ser utilizada de forma legítima em determinados cenários de automação e administração, mas também pode aparecer durante atividades maliciosas para dificultar a análise superficial da linha de comando.

Em uma investigação real, a presença de:

```text
powershell.exe -enc
```

seria considerada um indicador relevante para análise adicional.

Entretanto, o uso do parâmetro `-enc` **não significa automaticamente que a atividade seja maliciosa**.

Neste laboratório, o conteúdo utilizado foi intencionalmente benigno e executado para fins de treinamento.

---

## Decodificação

Durante a análise, o conteúdo Base64 presente na linha de comando foi analisado manualmente.

Valor observado:

```text
ZQBjAGgAbwAgAEwAVgBNADcA
```

Conteúdo correspondente:

```text
echo LVM7
```

A decodificação foi realizada como parte da análise do artefato.

Não foi esperado um novo evento de segurança referente especificamente à etapa de decodificação, pois essa atividade representa uma ação realizada pelo analista durante a investigação e não necessariamente uma nova criação de processo registrada pelo Windows.

---

## Limitação da Telemetria

O Wazuh forneceu evidências da **criação do processo PowerShell** e da presença do parâmetro `-enc`.

Entretanto, a decodificação do conteúdo não gera necessariamente um evento separado no Windows Security Log.

Dessa forma, a investigação foi baseada principalmente no:

```text
Event ID 4688
```

e na análise manual da `commandLine`.

Essa limitação demonstra a importância de utilizar diferentes fontes de telemetria em investigações envolvendo PowerShell.

Em ambientes corporativos, mecanismos adicionais de logging, como **PowerShell Script Block Logging**, podem fornecer maior visibilidade sobre o conteúdo efetivamente executado.

---

## Avaliação de Risco

### Classificação

**Suspeito / Requer investigação adicional**

### Severidade

**Média**

### Justificativa

Os principais indicadores observados foram:

```text
PowerShell
    ↓
-EncodedCommand
    ↓
Base64
    ↓
Comando executado
```

A utilização de comandos codificados pode dificultar a análise inicial de uma atividade.

Porém, neste caso:

* o usuário era conhecido;
* o endpoint pertencia ao laboratório;
* o comando utilizado era benigno;
* a atividade foi intencional;
* não foram observados payloads maliciosos.

Portanto, o caso representa uma **simulação de comportamento potencialmente suspeito**, e não um comprometimento confirmado.

---

## MITRE ATT&CK

### Técnica Principal

**T1059.001 — PowerShell**

### Tática

**Execution**

A técnica descreve o uso do PowerShell para execução de comandos e scripts.

O uso de `-EncodedCommand` foi analisado como uma característica de ofuscação do comando dentro da execução do PowerShell.

### Técnica relacionada

**T1027 — Obfuscated Files or Information**

A utilização de conteúdo codificado pode ser analisada dentro do contexto de técnicas de ofuscação.

Neste laboratório, entretanto, o conteúdo utilizado era benigno.

---

## Investigação

Durante a investigação foi possível analisar os seguintes campos:

```text
data.win.system.eventID
data.win.eventdata.commandLine
data.win.eventdata.parentProcessName
data.win.eventdata.newProcessName
data.win.eventdata.subjectUserName
data.win.eventdata.subjectDomainName
data.win.eventdata.subjectLogonId
```

Um filtro utilizado no Wazuh foi:

```text
agent.name:PC-TI AND data.win.system.eventID:4688 AND data.win.eventdata.subjectUserName:suporte.ti
```

A análise da `commandLine` permitiu localizar o uso de:

```text
-enc
```

e identificar o conteúdo codificado.

---

## Evidências

As evidências deste caso encontram-se em:

```text
evidencias/caso07/
```

Arquivos:

```text
01-powershell-encoded.png
02-powershell-decoded.png
```

### Evidência 01 — Event ID 4688

Demonstra o evento coletado pelo Wazuh contendo:

```text
Event ID: 4688
Usuário: suporte.ti
Host: PC-TI
Processo pai: powershell.exe
Novo processo: powershell.exe
Command Line: powershell.exe -enc <Base64>
```

Essa evidência demonstra a detecção do comportamento pelo SIEM.

### Evidência 02 — Execução no Endpoint

Demonstra a execução do comando no endpoint `PC-TI`:

```text
powershell.exe -enc ZQBjAGgAbwAgAEwAVgBNADcA
```

e o resultado benigno:

```text
LVM7
```

Essa evidência demonstra que o teste foi realizado de forma controlada no endpoint.

---

## Resultado

Foi possível identificar:

* Endpoint envolvido;
* Endereço IP;
* Usuário responsável;
* Processo pai;
* Novo processo;
* Logon ID;
* Event ID 4688;
* Linha de comando;
* Parâmetro `-enc`;
* Conteúdo codificado;
* Comando benigno utilizado;
* Detecção através do Wazuh.

A atividade foi detectada e correlacionada com sucesso.

---

## Conclusão

O Caso 07 demonstrou como o Wazuh pode ser utilizado para identificar a execução de **PowerShell com comandos codificados através do parâmetro ****`-EncodedCommand`**.

O Event ID 4688 permitiu identificar o usuário `suporte.ti`, o endpoint `PC-TI`, os processos pai e filho e a linha de comando contendo o conteúdo codificado.

A análise manual do Base64 permitiu identificar o comando benigno utilizado durante a simulação.

Embora o uso de `-EncodedCommand` possa ser observado em atividades de evasão ou ofuscação durante ataques, a presença desse parâmetro isoladamente não é suficiente para confirmar comportamento malicioso.

Neste laboratório, a atividade foi intencional e controlada, utilizando um comando benigno.

O caso demonstrou a importância de analisar **process creation, command line, usuário, processo pai/filho e parâmetros do PowerShell** durante atividades de Threat Hunting.

---

**Status:** Concluído

**Ambiente:** Laboratório controlado

**Resultado:** Atividade detectada, analisada e documentada com sucesso.

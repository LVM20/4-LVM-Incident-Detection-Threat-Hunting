# Caso 09 — Múltiplas Falhas de Autenticação

## Objetivo

Investigar uma atividade controlada de múltiplas tentativas de autenticação utilizando uma credencial incorreta no endpoint **PC-TI**.

O objetivo deste caso é demonstrar como o Windows registra falhas de autenticação através do **Event ID 4625** e como o Wazuh permite identificar, correlacionar e analisar uma sequência de tentativas de login malsucedidas.

---

## Cenário

A atividade foi realizada de forma controlada no endpoint **PC-TI**, pertencente ao laboratório **LVM Technologies**.

Foi utilizada uma credencial incorreta associada à conta:

```text
LVM\suporte.ti
```

A tentativa foi realizada localmente através do próprio endpoint, utilizando o `net.exe` para gerar eventos de autenticação.

A atividade foi executada intencionalmente para gerar telemetria e permitir sua investigação no Wazuh.

---

## Ambiente

* Host: `PC-TI`
* Endereço IP: `10.10.10.22`
* Domínio: `lvm.local`
* Usuário responsável pela execução: `Administrador`
* Conta alvo: `suporte.ti@lvm.local`
* SIEM: Wazuh
* Evento principal: `4625`
* Evento complementar: `4688`

---

## Execução

A tentativa de autenticação foi realizada utilizando o `net.exe` através do PowerShell.

O evento de criação de processo registrou:

```text
Processo pai: powershell.exe
Novo processo: net.exe
Usuário: Administrador
Domínio: LVM
Endpoint: PC-TI
```

A linha de comando observada foi:

```text
net.exe use \\localhost\IPC$ /user:LVM\suporte.ti [credencial incorreta]
```

A execução foi realizada contra o próprio endpoint através de:

```text
127.0.0.1
```

A atividade teve como objetivo gerar falhas de autenticação controladas.

---

## Eventos Observados

### Event ID 4688 — Criação de Processo

O Windows registrou a execução do `net.exe` utilizado na tentativa de autenticação.

Informações identificadas:

```text
Usuário: Administrador
Processo pai: powershell.exe
Novo processo: net.exe
Host: PC-TI.lvm.local
Event ID: 4688
```

Esse evento permitiu identificar o processo utilizado para realizar a tentativa e estabelecer a relação entre o usuário responsável e a atividade.

---

### Event ID 4625 — Falha de Autenticação

Após a execução do comando, o Windows registrou falhas de autenticação através do **Event ID 4625**.

Os eventos foram detectados pelo Wazuh através da regra:

```text
Rule ID: 60122
Descrição: Logon Failure - Unknown user or bad password
Nível: 5
```

Foram observadas quatro falhas consecutivas:

```text
14:08:34.470 → Event ID 4625
14:08:37.061 → Event ID 4625
14:08:39.123 → Event ID 4625
14:08:42.717 → Event ID 4625
```

As quatro ocorrências aconteceram em aproximadamente oito segundos.

---

## Análise do Evento 4625

Um dos eventos analisados apresentou os seguintes dados:

```text
Event ID:              4625
Target User:           suporte.ti@lvm.local
Workstation:           PC-TI
IP Address:            127.0.0.1
Logon Type:            2
Authentication:        Negotiate
Status:                0xc000006d
SubStatus:             0xc000006a
```

O campo:

```text
SubStatus: 0xc000006a
```

é particularmente relevante, pois indica que a falha ocorreu devido a uma **senha incorreta**.

O código:

```text
Status: 0xc000006d
```

representa uma falha de autenticação.

---

## Origem da Tentativa

O evento apresentou:

```text
IP Address: 127.0.0.1
Workstation: PC-TI
```

O endereço `127.0.0.1` corresponde ao endereço de loopback do próprio sistema.

Portanto, as evidências disponíveis indicam que a atividade foi originada localmente no endpoint `PC-TI`, não sendo possível classificá-la como uma tentativa de autenticação remota.

Essa informação é importante para evitar uma interpretação incorreta do incidente.

---

## Correlação dos Eventos

A sequência da atividade pôde ser reconstruída da seguinte forma:

```text
Administrador
      │
      ▼
PowerShell
      │
      ▼
net.exe
      │
      ▼
Tentativa de autenticação
      │
      ▼
LVM\suporte.ti
      │
      ▼
Credencial incorreta
      │
      ▼
Event ID 4625
      │
      ├── 14:08:34
      ├── 14:08:37
      ├── 14:08:39
      └── 14:08:42
```

A correlação entre o **Event ID 4688** e os **Event ID 4625** permitiu relacionar a execução do processo responsável pela tentativa com as falhas de autenticação posteriormente registradas.

---

## Investigação no Wazuh

Durante a investigação foram utilizados filtros para localizar os eventos relacionados à atividade.

### Criação do processo

```text
agent.name:PC-TI AND data.win.system.eventID:4688 AND data.win.eventdata.newProcessName:*net.exe*
```

### Falhas de autenticação

```text
agent.name:PC-TI AND data.win.system.eventID:4625
```

### Conta alvo

```text
agent.name:PC-TI AND data.win.system.eventID:4625 AND data.win.eventdata.targetUserName:*suporte.ti*
```

Esses filtros permitiram localizar tanto a execução do processo quanto as falhas de autenticação associadas.

---

## Avaliação de Risco

A sequência de quatro falhas de autenticação em aproximadamente oito segundos é relevante para Threat Hunting.

Em um ambiente corporativo real, múltiplas falhas de autenticação em curto intervalo podem estar associadas a:

* Password guessing;
* Tentativas automatizadas de autenticação;
* Credenciais incorretas utilizadas por scripts;
* Erros de configuração;
* Tentativas de acesso não autorizadas;
* Atividades de pós-exploração.

Entretanto, a atividade deste caso foi **intencionalmente gerada no laboratório**, utilizando uma credencial incorreta.

Além disso, a origem observada foi:

```text
127.0.0.1
```

Portanto, não existem evidências neste caso que indiquem uma tentativa remota de ataque.

---

## MITRE ATT&CK

### Técnica Relacionada

**T1110 — Brute Force**

**Tática**

* Credential Access

A técnica T1110 está relacionada a tentativas de obtenção de acesso através de repetidas tentativas de autenticação.

Neste laboratório, o comportamento foi apenas **simulado de forma controlada** para demonstrar a capacidade de detecção e investigação.

O caso não deve ser interpretado como evidência de um ataque real de brute force.

---

## Evidências

As evidências deste caso encontram-se em:

```text
evidencias/caso09/
```

Arquivos:

* `01-net-authentication-attempt.png`
* `02-multiple-logon-failures.png`
* `03-incorrect-password-details.png`

### Evidência 01 — Tentativa de Autenticação

Demonstra o **Event ID 4688**, mostrando a execução do `net.exe` através do PowerShell.

Principais informações:

```text
Usuário: Administrador
Processo pai: powershell.exe
Novo processo: net.exe
Conta alvo: LVM\suporte.ti
```

### Evidência 02 — Múltiplas Falhas

Demonstra os quatro eventos **4625** detectados pelo Wazuh em aproximadamente oito segundos.

A evidência demonstra a repetição das falhas de autenticação.

### Evidência 03 — Detalhes da Falha

Demonstra os campos técnicos do Event ID 4625:

```text
Target User: suporte.ti@lvm.local
Status: 0xc000006d
SubStatus: 0xc000006a
Logon Type: 2
IP Address: 127.0.0.1
```

Esses campos permitem confirmar que a falha ocorreu devido à utilização de uma senha incorreta e que a origem foi local.

---

## Resultado

Foi possível identificar:

* Computador afetado;
* Endereço IP;
* Usuário responsável pela execução;
* Conta alvo;
* Processo utilizado;
* Processo pai;
* Evento de criação do processo;
* Eventos de falha de autenticação;
* Regra acionada pelo Wazuh;
* Código de erro da autenticação;
* SubStatus indicando senha incorreta;
* Tipo de logon;
* Origem local da tentativa;
* Repetição das tentativas em curto intervalo.

---

## Conclusão

O Caso 09 demonstrou como o Wazuh pode ser utilizado para detectar e investigar múltiplas falhas de autenticação em endpoints Windows.

A correlação entre o **Event ID 4688** e os **Event ID 4625** permitiu reconstruir a atividade desde a execução do `net.exe` até as quatro falhas de autenticação registradas pelo Windows.

A análise do `SubStatus 0xc000006a` permitiu determinar que as falhas estavam relacionadas à utilização de uma senha incorreta.

A origem `127.0.0.1` demonstrou que a atividade ocorreu localmente no próprio endpoint `PC-TI`, não havendo evidências suficientes para classificá-la como uma tentativa remota.

Embora o padrão de múltiplas falhas em curto intervalo seja relevante para Threat Hunting e possa ser associado a comportamentos de password guessing, neste caso a atividade foi intencionalmente simulada e controlada.

O caso demonstrou a importância da correlação entre **process creation, autenticação, conta alvo, códigos de erro e origem da tentativa** para diferenciar atividades suspeitas de eventos legítimos ou testes controlados.

---

**Status:** Concluído

**Ambiente:** Laboratório controlado

**Resultado:** Múltiplas falhas de autenticação detectadas, correlacionadas e investigadas com sucesso.

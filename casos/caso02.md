# Caso 02 — Execução de Comandos e Reconhecimento via PowerShell

## Objetivo

Investigar uma atividade controlada de execução de comandos através do **PowerShell** no endpoint **PC-RH**, identificando processos criados, usuário responsável e relação entre processos pai e filho.

O objetivo é demonstrar como eventos de criação de processos podem ser utilizados pelo **Wazuh** para identificar comportamentos compatíveis com administração legítima ou atividades de reconhecimento em um ambiente Windows.

---

## Cenário

A atividade foi realizada de forma controlada no endpoint **PC-RH**, pertencente ao laboratório **LVM Technologies**.

Durante a investigação foram analisadas execuções realizadas pela conta **`barbara.rh`**, com foco na cadeia de processos originada a partir do PowerShell.

---

## Ambiente

* Host: **PC-RH**
* Endereço IP: `10.10.10.20`
* Domínio: `LVM`
* Sistema Operacional: Windows
* Usuário analisado: `barbara.rh`
* SIEM: Wazuh

---

## Hipótese de Investigação

A hipótese analisada foi a existência de execução de comandos de reconhecimento utilizando ferramentas nativas do Windows através do PowerShell.

Ferramentas como `whoami.exe` e `net.exe` possuem utilização administrativa legítima, porém também podem aparecer durante etapas de descoberta de informações após um comprometimento.

Por isso, a investigação buscou determinar:

* Qual usuário executou os comandos;
* Qual endpoint foi afetado;
* Qual processo iniciou a atividade;
* Quais processos filhos foram criados;
* Qual foi a sequência de execução;
* Se existiam evidências adicionais de comportamento malicioso.

---

## Evidências Encontradas

Foram identificados eventos **Windows Event ID 4688**, responsáveis pelo registro da criação de novos processos.

### Regra do Wazuh

```text
Rule ID: 67027
Descrição: A process was created.
Nível: 3
```

Os eventos analisados apresentaram o seguinte contexto:

```text
Host: PC-RH.lvm.local
Usuário: barbara.rh
Evento: 4688
```

Entre os processos identificados estavam:

```text
powershell.exe
    └── whoami.exe
```

e:

```text
powershell.exe
    └── net.exe
        └── net1.exe
```

A relação entre os processos foi obtida através dos campos de processo pai e processo criado registrados pelo Windows.

---

## Evento 4688 — whoami.exe

Um dos eventos analisados registrou a criação do processo:

```text
whoami.exe
```

com:

```text
Processo pai: powershell.exe
Usuário: barbara.rh
Host: PC-RH.lvm.local
Evento: 4688
```

O `whoami.exe` é uma ferramenta nativa do Windows utilizada para identificar o contexto da conta atualmente utilizada pelo processo.

Dentro de uma investigação de segurança, sua execução pode ser relevante quando aparece em conjunto com outras ferramentas de descoberta.

---

## Evento 4688 — net.exe

Também foi identificada a criação do processo:

```text
net.exe
```

originado a partir de:

```text
powershell.exe
```

Posteriormente foi observado:

```text
net.exe
    └── net1.exe
```

O utilitário `net.exe` possui diversas funções administrativas no Windows, incluindo operações relacionadas a usuários, grupos, serviços e sessões.

Como o evento analisado não apresenta, neste caso, evidência suficiente para determinar exatamente qual subcomando foi utilizado, a atividade é tratada como **indicador de investigação**, e não como confirmação de reconhecimento malicioso.

---

## Correlação dos Processos

A sequência observada pode ser representada da seguinte maneira:

```text
barbara.rh
    │
    ▼
powershell.exe
    │
    ├──► whoami.exe
    │
    └──► net.exe
             │
             └──► net1.exe
```

Essa relação demonstra a criação de processos adicionais a partir de uma sessão do PowerShell.

A análise de processos pai e filho é importante porque permite reconstruir o contexto de execução mesmo quando o conteúdo completo do comando não está disponível.

---

## Event ID 4104

Durante a investigação não foram identificados eventos **Event ID 4104** correspondentes ao registro de blocos de script do PowerShell.

Dessa forma, a investigação foi baseada principalmente nos eventos **4688**.

Mesmo sem o 4104, os eventos de criação de processos permitiram identificar:

* Usuário responsável;
* Endpoint;
* Processo pai;
* Processo filho;
* Sequência de execução;
* Horário da atividade;
* Contexto de segurança.

---

## Análise de Segurança

Os processos observados possuem utilização legítima em ambientes Windows.

Portanto, os eventos analisados **não são suficientes isoladamente para confirmar comprometimento do endpoint**.

Entretanto, a execução de ferramentas nativas através do PowerShell pode ser relevante em uma investigação de Threat Hunting, especialmente quando combinada com outros indicadores, como:

* Execução de comandos incomuns;
* Alterações de contas;
* Descoberta de grupos;
* Descoberta de usuários;
* Alterações de privilégios;
* Comunicação com hosts externos;
* Execução de ferramentas administrativas fora do padrão.

Neste laboratório, a atividade foi executada de forma controlada e autorizada.

---

## MITRE ATT&CK

A atividade apresenta relação comportamental com técnicas de descoberta do MITRE ATT&CK, principalmente quando ferramentas nativas são utilizadas para obter informações sobre o ambiente.

### Técnica relacionada

**T1059.001 — PowerShell**

A técnica representa o uso do PowerShell para execução de comandos e scripts.

Dependendo dos comandos efetivamente utilizados, outras técnicas de Discovery podem ser aplicáveis.

Neste caso, a associação deve ser considerada **contextual**, pois os eventos disponíveis não comprovam, por si só, uma atividade maliciosa.

---

## Investigação no Wazuh

Foram utilizados filtros no Wazuh para localizar os eventos relacionados ao endpoint e ao usuário analisado.

### Eventos do endpoint

```text
manager.name:lvm AND agent.name:PC-RH AND data.win.system.eventID:4688
```

### Eventos relacionados ao usuário

```text
manager.name:lvm AND agent.name:PC-RH AND data.win.eventdata.subjectUserName:barbara.rh AND data.win.system.eventID:4688
```

### PowerShell

```text
manager.name:lvm AND agent.name:PC-RH AND data.win.system.eventID:4688 AND data.win.eventdata.parentProcessName:*powershell.exe*
```

Esses filtros permitiram reduzir o conjunto de eventos e identificar a cadeia de processos relacionada à investigação.

---

## Resultado da Investigação

A investigação permitiu identificar:

* Endpoint afetado: `PC-RH`;
* IP: `10.10.10.20`;
* Usuário: `barbara.rh`;
* Processo pai: `powershell.exe`;
* Processo filho: `whoami.exe`;
* Processo filho: `net.exe`;
* Processo descendente: `net1.exe`;
* Evento utilizado: `4688`;
* Regra Wazuh: `67027`;
* Ausência de eventos 4104 no conjunto analisado.

---

## Evidências

As evidências deste caso encontram-se em:

```text
evidencias/caso02/
```

Arquivos sugeridos:

```text
01-net1.png
02-netuser.png
03-whoami.png
```

### Evidência 01 — whoami

Captura contendo o evento 4688 relacionado à execução de:

```text
net1.exe
```

Deve ser possível visualizar:

* Usuário;
* Host;
* Processo pai;
* Processo criado;
* Event ID.

### Evidência 02 — net

Captura contendo o evento 4688 relacionado à execução de:

```text
netuser.exe
```

Deve demonstrar a relação com:

```text
powershell.exe
```

### Evidência 03 — Cadeia de processos

Captura mostrando a sequência:

```text
powershell.exe
    ├── whoami.exe
    └── net.exe
         └── net1.exe
```

---

## Conclusão

O Caso 02 demonstrou como o monitoramento de **process creation** pode ser utilizado para investigar atividades executadas através do PowerShell em endpoints Windows.

A análise dos eventos **4688** permitiu identificar o usuário, o endpoint e a relação entre os processos:

```text
powershell.exe
    ├── whoami.exe
    └── net.exe
         └── net1.exe
```

Embora essas ferramentas possam ser utilizadas legitimamente por administradores, sua execução pode representar um indicador relevante durante atividades de Threat Hunting.

A ausência do Event ID 4104 limitou a visibilidade sobre o conteúdo completo dos scripts PowerShell, porém os eventos 4688 forneceram evidências suficientes para reconstruir a cadeia básica de execução.

Não foram encontradas evidências suficientes neste conjunto de eventos para confirmar comprometimento do endpoint.

---

**Status:** Concluído

**Ambiente:** Laboratório controlado

**Resultado:** Atividade detectada, analisada e documentada com sucesso.


# Caso 03 — Reconhecimento Local via PowerShell

## Objetivo

Investigar uma sequência controlada de processos executados através do **PowerShell** no endpoint **PC-FIN**, identificando possíveis características de reconhecimento local do ambiente Windows.

O objetivo é demonstrar como o **Wazuh** pode ser utilizado para identificar e correlacionar processos nativos do Windows executados durante uma mesma sessão de usuário.

---

## 1. Contexto

Durante uma atividade de Threat Hunting no ambiente da **LVM Technologies**, foi analisada uma sequência de processos executados no endpoint **PC-FIN**.

A atividade envolveu a conta:

```text
Usuário: lais.fin
Host: PC-FIN
IP: 10.10.10.21
Domínio: LVM
```

Foram observadas múltiplas ferramentas nativas do Windows sendo executadas a partir do PowerShell.

---

## 2. Hipótese de Investigação

A hipótese analisada foi a possibilidade de a conta **`lais.fin`** estar realizando reconhecimento do ambiente local.

A sequência observada possui características compatíveis com a obtenção de informações básicas sobre:

* Identidade do usuário;
* Nome do computador;
* Configuração de rede;
* Usuários, grupos ou outros recursos administrativos.

Esse comportamento pode ocorrer durante atividades administrativas legítimas, mas também pode aparecer durante etapas iniciais de uma intrusão.

---

## 3. Ambiente

| Item     | Informação    |
| -------- | ------------- |
| Endpoint | `PC-FIN`      |
| IP       | `10.10.10.21` |
| Domínio  | `LVM`         |
| Usuário  | `lais.fin`    |
| Sistema  | Windows       |
| SIEM     | Wazuh         |

---

## 4. Evidências Encontradas

Foram identificados eventos **Windows Event ID 4688**, responsáveis pelo registro da criação de novos processos.

### Regra do Wazuh

```text
Rule ID: 67027
Descrição: A process was created.
Nível: 3
```

Durante a investigação foram observadas as seguintes ferramentas:

```text
powershell.exe
    ├── whoami.exe
    ├── hostname.exe
    ├── ipconfig.exe
    ├── net.exe
    ├── net.exe
    └── net.exe
```

A relação entre os processos foi identificada através dos campos de processo pai e processo criado presentes nos eventos Windows.

---

## 5. Cadeia de Processos

A atividade pode ser representada da seguinte maneira:

```text
lais.fin
    │
    ▼
powershell.exe
    │
    ├──► whoami.exe
    │
    ├──► hostname.exe
    │
    ├──► ipconfig.exe
    │
    ├──► net.exe
    │
    ├──► net.exe
    │
    └──► net.exe
```

A sequência demonstra a utilização de diferentes ferramentas nativas a partir de uma mesma sessão do PowerShell.

---

## 6. Análise das Ferramentas

### whoami.exe

O `whoami.exe` permite identificar o contexto de usuário associado à execução.

Em um cenário de investigação, sua utilização pode ser relevante para determinar qual identidade está sendo utilizada pelo processo.

### hostname.exe

O `hostname.exe` retorna o nome do computador.

Essa informação pode ser utilizada para identificar o equipamento atual durante uma atividade de reconhecimento.

### ipconfig.exe

O `ipconfig.exe` permite consultar informações relacionadas à configuração das interfaces de rede.

Sua execução pode fornecer informações sobre endereços IP, gateways e outros parâmetros de rede configurados no endpoint.

### net.exe

O `net.exe` é uma ferramenta administrativa nativa do Windows com diversas funcionalidades.

Dependendo do argumento utilizado, pode ser empregado para consultar ou modificar informações relacionadas a:

* Usuários;
* Grupos;
* Sessões;
* Serviços;
* Recursos de rede.

No conjunto de eventos analisado, entretanto, **não foi possível determinar exatamente quais argumentos foram utilizados**.

---

## 7. Execução Repetida de net.exe

Foram identificadas três execuções de `net.exe` em sequência:

```text
19:09:17 → PowerShell → net.exe
19:09:21 → PowerShell → net.exe
19:09:25 → PowerShell → net.exe
```

Os eventos apresentaram o mesmo contexto:

```text
Usuário: lais.fin
Logon ID: 0x9d366
Host: PC-FIN.lvm.local
Processo pai: powershell.exe
```

A repetição do mesmo utilitário em um intervalo curto aumentou a relevância da atividade para o Threat Hunting.

Entretanto, esse comportamento **não é suficiente isoladamente para determinar atividade maliciosa**.

---

## 8. Análise do Event ID 4688

O **Event ID 4688** registra a criação de novos processos no Windows.

Nos eventos analisados foi possível identificar:

* Usuário responsável;
* Domínio;
* Endpoint;
* Processo pai;
* Processo filho;
* Logon ID;
* Horário da execução;
* Identificadores dos processos.

Um dos eventos apresentou:

```text
Event ID: 4688

Usuário:
lais.fin

Domínio:
LVM

Processo pai:
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

Novo processo:
C:\Windows\System32\net.exe

Logon ID:
0x9d366
```

---

## 9. Limitação de Visibilidade

Um ponto importante identificado durante a investigação foi a ausência da linha de comando completa nos eventos analisados.

O campo relacionado à:

```text
Command Line
```

estava vazio.

Por esse motivo, não foi possível determinar exatamente qual operação foi realizada pelo `net.exe`.

Não é possível afirmar, apenas com esses eventos, se foram utilizados comandos como:

```text
net user
net group
net localgroup
net view
```

ou outras funcionalidades.

Essa limitação reduz a capacidade de determinar a intenção exata da atividade.

---

## 10. Correlação do Contexto

Os eventos analisados apresentaram o mesmo:

```text
Logon ID: 0x9d366
```

e estavam associados ao usuário:

```text
lais.fin
```

Isso permite correlacionar os processos dentro do mesmo contexto de logon.

A sequência observada foi:

```text
whoami.exe
      ↓
hostname.exe
      ↓
ipconfig.exe
      ↓
net.exe
      ↓
net.exe
      ↓
net.exe
```

Essa sequência apresenta características compatíveis com uma atividade de reconhecimento local, embora não seja suficiente para confirmar uma intrusão.

---

## 11. Avaliação de Risco

A atividade foi classificada como:

```text
Suspeita / Relevante para investigação
```

### Fatores que aumentaram a relevância

* Execução de múltiplas ferramentas nativas;
* Uso do PowerShell;
* Sequência de comandos relacionada à identificação do ambiente;
* Execução repetida de `net.exe`;
* Utilização de uma conta de usuário comum;
* Processos associados ao mesmo contexto de logon.

### Fatores que impedem uma conclusão de comprometimento

* As ferramentas possuem uso administrativo legítimo;
* Não há evidência suficiente de intenção maliciosa;
* A linha de comando não estava disponível;
* Não foram observados, neste conjunto, indicadores posteriores claros de comprometimento.

Portanto, o caso não deve ser classificado como incidente confirmado.

---

## 12. MITRE ATT&CK

### Técnica principal

**T1059.001 — PowerShell**

A atividade está relacionada ao uso do PowerShell para execução de comandos no endpoint.

### Técnicas de Discovery relacionadas

Dependendo dos argumentos efetivamente utilizados, os comandos observados podem estar relacionados a técnicas de descoberta do MITRE ATT&CK.

Entretanto, devido à ausência da linha de comando completa, **não foi atribuída uma técnica específica de Discovery como evidência confirmada**.

A associação deve ser tratada como contexto de investigação.

---

## 13. Investigação no Wazuh

Foram utilizados filtros para localizar os eventos relacionados ao endpoint e ao usuário.

### Todos os processos do endpoint

```text
manager.name:lvm AND agent.name:PC-FIN AND data.win.system.eventID:4688
```

### Processos do usuário

```text
manager.name:lvm AND agent.name:PC-FIN AND data.win.eventdata.subjectUserName:lais.fin AND data.win.system.eventID:4688
```

### Processos iniciados pelo PowerShell

```text
manager.name:lvm AND agent.name:PC-FIN AND data.win.system.eventID:4688 AND data.win.eventdata.parentProcessName:*powershell.exe*
```

Esses filtros permitiram reduzir o volume de eventos e identificar a sequência investigada.

---

## 14. Evidências

As evidências deste caso encontram-se em:

```text
evidencias/caso03/
```

### Evidência 01 — Reconhecimento via PowerShell

```text
01-reconhecimento-powershell.png
```

Captura demonstrando os eventos de criação de processos relacionados às ferramentas nativas.

### Evidência 02 — Execução de net.exe

```text
02-execucao-net.png
```

Captura demonstrando uma das execuções de `net.exe`, incluindo usuário, processo pai, processo criado e Event ID 4688.

Captura demonstrando o filtro utilizado para localizar os eventos relacionados ao usuário `lais.fin`.

---

## 15. Resultado da Investigação

```text
Classificação: Suspeito / Requer investigação adicional
Severidade: Média
Endpoint: PC-FIN
IP: 10.10.10.21
Usuário: lais.fin
Event ID: 4688
Rule ID: 67027
```

Foi possível reconstruir uma sequência de execução envolvendo:

```text
powershell.exe
    ├── whoami.exe
    ├── hostname.exe
    ├── ipconfig.exe
    └── net.exe
         ├── net.exe
         └── net.exe
```

---

## 16. Conclusão

O Caso 03 demonstrou como a análise de **process creation** pode revelar comportamentos compatíveis com reconhecimento local em endpoints Windows.

A correlação dos eventos **4688**, do usuário `lais.fin`, do **Logon ID ****`0x9d366`** e dos processos pai/filho permitiu reconstruir a sequência de execução.

A utilização conjunta de `whoami.exe`, `hostname.exe`, `ipconfig.exe` e múltiplas execuções de `net.exe` tornou o comportamento relevante para Threat Hunting.

Entretanto, a ausência da linha de comando completa impediu determinar exatamente quais operações foram executadas pelo `net.exe`.

Dessa forma, o caso foi classificado como **atividade suspeita/relevante para investigação**, sem evidências suficientes para confirmar comprometimento do endpoint.

Como melhoria para futuras investigações, recomenda-se aumentar a visibilidade sobre PowerShell e linha de comando dos processos, permitindo identificar com maior precisão os comandos executados e facilitar a correlação com outras técnicas de Discovery.

---

**Status:** Concluído

**Ambiente:** Laboratório controlado

**Resultado:** Atividade detectada, correlacionada, analisada e documentada com sucesso.


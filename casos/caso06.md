# Caso 06 — Criação de Serviço Windows

## Objetivo

Investigar uma atividade controlada de criação de um serviço Windows utilizando o utilitário `sc.exe`.

O objetivo deste caso é demonstrar como o Windows registra a criação de processos e serviços e como o Wazuh permite correlacionar esses eventos para identificar uma possível técnica de persistência ou execução privilegiada.

---

## Cenário

A atividade foi realizada de forma controlada no endpoint **PC-TI**, pertencente ao laboratório **LVM Technologies**.

Foi criado um serviço denominado **LVM-testservice**, configurado para utilizar o executável `notepad.exe` e executar sob a conta **LocalSystem**.

A atividade foi realizada intencionalmente para gerar eventos de auditoria e permitir sua investigação no Wazuh.

---

## Ambiente

* Host: PC-TI
* Endereço IP: 10.10.10.22
* Domínio: LVM
* Sistema Operacional: Windows
* Usuário responsável pela ação: Administrador
* Serviço criado: LVM-testservice
* Executável configurado: `C:\Windows\System32\notepad.exe`
* Conta do serviço: LocalSystem

---

## Execução

O serviço foi criado utilizando o utilitário `sc.exe`.

Linha de comando registrada pelo Windows:

```cmd
sc.exe create LVM-testservice binPath= C:\Windows\System32\notepad.exe start= demand
```

A execução ocorreu através do PowerShell.

Essa atividade foi executada de forma controlada para gerar telemetria e validar a capacidade de detecção do Wazuh.

---

## Eventos Observados

### Event ID 4688 — Criação de Processo

O Windows registrou a criação do processo responsável pela criação do serviço.

Informações identificadas:

* Processo pai: `powershell.exe`
* Processo filho: `sc.exe`
* Usuário: `Administrador`
* Domínio: `LVM`
* Host: `PC-TI.lvm.local`

Linha de comando registrada:

```cmd
C:\Windows\system32\sc.exe create LVM-testservice binPath= C:\Windows\System32\notepad.exe start= demand
```

### Regra do Wazuh

* Rule ID: **67027**
* Descrição: **A process was created**
* Nível: **3**

Esse evento permitiu identificar o processo utilizado, o usuário responsável e a linha de comando empregada na criação do serviço.

---

### Event ID 7045 — Instalação de Serviço

O Windows registrou a instalação do serviço através do **Service Control Manager**.

Informações observadas:

* Nome do serviço: `LVM-testservice`
* Arquivo do serviço: `C:\Windows\System32\notepad.exe`
* Tipo: Serviço de modo de usuário
* Tipo de inicialização: Sob demanda
* Conta de serviço: `LocalSystem`
* Host: `PC-TI.lvm.local`

O Event ID **7045** confirmou que o serviço foi efetivamente registrado no sistema.

---

## Investigação

Durante a análise foram utilizados filtros no Wazuh para localizar os eventos relacionados à atividade.

### Criação do processo `sc.exe`

```text
manager.name:lvm AND agent.name:PC-TI AND data.win.system.eventID:4688 AND data.win.eventdata.newProcessName:*sc.exe*
```

### Busca pela criação do serviço

```text
manager.name:lvm AND agent.name:PC-TI AND data.win.system.eventID:7045
```

### Busca pelo serviço

```text
manager.name:lvm AND agent.name:PC-TI AND data.win.eventdata.serviceName:LVM-testservice
```

Esses filtros permitiram localizar as diferentes etapas da atividade no endpoint monitorado.

---

## Correlação dos Eventos

A sequência da atividade pôde ser reconstruída da seguinte forma:

1. O usuário **Administrador** iniciou uma sessão elevada.
2. O PowerShell executou o utilitário `sc.exe`.
3. O Windows registrou a criação do processo através do **Event ID 4688**.
4. O comando criou o serviço **LVM-testservice**.
5. O Windows registrou a instalação do serviço através do **Event ID 7045**.
6. O serviço foi configurado para utilizar `notepad.exe`.
7. O serviço foi configurado para utilizar a conta **LocalSystem**.
8. Após a coleta das evidências, o serviço foi removido do endpoint.

A cadeia observada foi:

```text
Administrador
      ↓
PowerShell
      ↓
sc.exe
      ↓
LVM-testservice
      ↓
notepad.exe
      ↓
LocalSystem
```

---

## Análise de Segurança

A criação de serviços pode representar uma atividade administrativa legítima.

Entretanto, a criação de um serviço apontando para um executável inesperado e utilizando a conta **LocalSystem** deve ser investigada, pois serviços podem ser utilizados por adversários para estabelecer persistência ou executar processos com privilégios elevados.

Em um ambiente real, uma atividade desse tipo poderia indicar:

* Persistência;
* Execução privilegiada;
* Abuso de serviços legítimos do Windows;
* Alteração não autorizada da configuração do sistema;
* Pós-exploração após comprometimento de um endpoint.

Neste laboratório, a atividade foi executada de forma autorizada e controlada para fins de aprendizado.

### Observação importante

Embora o serviço tenha sido configurado para utilizar:

```text
C:\Windows\System32\notepad.exe
```

não foi encontrada uma evidência conclusiva no Wazuh confirmando a execução do `notepad.exe` como processo iniciado pelo serviço.

Portanto, a execução do payload **não foi considerada confirmada** durante a investigação.

---

## MITRE ATT&CK

### Técnica Principal

**T1543.003 — Windows Service**

**Tática**

* Persistence
* Privilege Escalation

A técnica descreve o abuso ou criação de serviços Windows para estabelecer persistência ou executar código com privilégios elevados.

A atividade simulada neste caso apresentou características compatíveis com essa técnica.

---

## Evidências

As evidências deste caso encontram-se em:

```text
evidencias/caso06/
```

Arquivos:

* `01-service-creation.png`
* `02-service-installed.png`
* `03-service-removal.png`

### Evidência 01 — Serviço Instalado

Demonstra o **Event ID 7045**, confirmando a instalação do serviço `LVM-testservice`.

Principais informações:

```text
Service Name: LVM-testservice
Image Path: C:\Windows\System32\notepad.exe
Account Name: LocalSystem
Start Type: Demand
```

### Evidência 02 — Criação do Serviço

Demonstra o **Event ID 4688**, mostrando a execução do `sc.exe` pelo usuário `Administrador`.

A linha de comando registrada contém a criação do serviço e o caminho do executável configurado.

### Evidência 03 — Remoção

Demonstra a remoção do serviço de teste após a conclusão da investigação.

---

## Resultado

Foi possível identificar:

* Computador afetado;
* Endereço IP;
* Usuário responsável;
* Processo utilizado;
* Processo pai;
* Linha de comando;
* Nome do serviço;
* Executável configurado;
* Conta utilizada pelo serviço;
* Evento de instalação do serviço;
* Técnica relacionada no MITRE ATT&CK;
* Remoção posterior do artefato.

---

## Conclusão

O Caso 06 demonstrou como o Wazuh pode ser utilizado para detectar e investigar atividades relacionadas à criação de serviços Windows.

A correlação dos eventos **4688** e **7045** permitiu reconstruir a sequência da atividade, desde a execução do `sc.exe` pelo usuário **Administrador** até o registro do serviço **LVM-testservice** pelo Service Control Manager.

A investigação também demonstrou a importância de analisar a diferença entre uma configuração e uma execução efetivamente confirmada. Embora `notepad.exe` tenha sido configurado como executável do serviço, sua execução não foi confirmada pela telemetria disponível.

Após a coleta das evidências, o serviço de teste foi removido e o ambiente foi restaurado.

---

**Status:** Concluído

**Ambiente:** Laboratório controlado

**Resultado:** Atividade detectada, correlacionada e investigada com sucesso.

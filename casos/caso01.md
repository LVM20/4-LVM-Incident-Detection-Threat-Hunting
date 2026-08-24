# Caso 01 — Criação de Conta e Elevação de Privilégio

## Objetivo

Investigar uma atividade controlada de criação de uma nova conta de usuário e posterior adição dessa conta ao grupo local **Administradores**.

O objetivo deste caso é demonstrar como o Windows registra essas ações por meio dos eventos de segurança e como o Wazuh permite detectar e investigar toda a sequência da atividade.

---

## Cenário

A atividade foi realizada de forma controlada no endpoint **PC-TI** pertencente ao laboratório **LVM Technologies**.

Foi criada uma nova conta de usuário denominada **test.hunt** e, em seguida, essa conta foi adicionada ao grupo local **Administradores** para simular uma alteração de privilégios.

---

## Ambiente

- Host: PC-TI
- Endereço IP: 10.10.10.22
- Domínio: LVM
- Sistema Operacional: Windows
- Usuário responsável pela ação: Administrador
- Conta criada: test.hunt

---

## Execução

A conta foi criada utilizando o comando:

```cmd
net user test.hunt [senha] /add
```

Após a criação da conta, ela foi adicionada ao grupo local **Administradores**.

Essa atividade foi executada intencionalmente para gerar eventos de auditoria e permitir sua investigação no Wazuh.

---

## Eventos Observados

### Event ID 4688 — Criação de Processo

O Windows registrou a execução do processo responsável pela criação da conta.

Informações identificadas:

- Processo pai: `net.exe`
- Processo filho: `net1.exe`
- Usuário: `Administrador`
- Domínio: `LVM`
- Host: `PC-TI.lvm.local`

Linha de comando registrada:

```cmd
net user test.hunt [senha] /add
```

### Regra do Wazuh

- Rule ID: **67027**
- Descrição: **A process was created**
- Nível: **3**

Esse evento permitiu identificar exatamente qual comando foi executado e qual usuário realizou a ação.

---

### Event ID 4720 — Criação de Conta

O Event ID **4720** confirmou a criação da nova conta de usuário.

Informações observadas:

- Conta criada: `test.hunt`
- Usuário responsável: `Administrador`
- Domínio: `LVM`
- Host: `PC-TI.lvm.local`

### Regra do Wazuh

- Rule ID: **60109**
- Descrição: **User account enabled or created**
- Nível: **8**

Esse evento confirma que uma nova conta foi criada no endpoint monitorado.

---

### Event ID 4732 — Alteração de Grupo

Após a criação da conta, o usuário **test.hunt** foi adicionado ao grupo local **Administradores**.

O Windows registrou essa alteração através do Event ID **4732**.

Informações observadas:

- Conta adicionada: `test.hunt`
- Grupo: `Administradores`
- Domínio do grupo: `Builtin`
- Usuário responsável: `Administrador`
- Host: `PC-TI.lvm.local`

### Regra do Wazuh

- Rule ID: **60154**
- Descrição: **Administrators Group Changed**
- Nível: **12**

Esse foi o evento de maior criticidade observado neste caso, pois representa a concessão de privilégios administrativos a uma conta de usuário.

---

## Investigação

Durante a análise foram utilizados filtros DQL para localizar cada etapa da atividade.

### Criação da conta

```text
manager.name:lvm AND agent.name:PC-TI AND data.win.system.eventID:4720
```

### Execução do comando

```text
manager.name:lvm AND agent.name:PC-TI AND data.win.system.eventID:4688 AND data.win.eventdata.commandLine:*test.hunt*
```

### Alteração do grupo Administradores

```text
manager.name:lvm AND agent.name:PC-TI AND data.win.system.eventID:4732
```

Esses filtros permitiram localizar rapidamente todos os eventos relacionados ao incidente.

---

## Correlação dos Eventos

A sequência da atividade pôde ser reconstruída da seguinte forma:

1. O usuário **Administrador** executou o comando para criação da conta.
2. O Windows registrou a criação do processo (Event ID 4688).
3. A conta **test.hunt** foi criada (Event ID 4720).
4. A conta foi adicionada ao grupo **Administradores** (Event ID 4732).
5. O Wazuh gerou um alerta de nível 12 indicando alteração no grupo de administradores.

---

## Análise de Segurança

A criação de contas de usuário pode representar uma atividade administrativa legítima.

Entretanto, a adição de uma nova conta ao grupo **Administradores** deve sempre ser validada, pois concede privilégios elevados ao usuário.

Caso essa ação ocorra sem autorização, ela pode indicar:

- Escalada de privilégios;
- Persistência após comprometimento;
- Criação de contas maliciosas;
- Manutenção de acesso privilegiado ao equipamento.

Neste laboratório, a atividade foi executada de forma autorizada e controlada para fins de aprendizado.

---

## MITRE ATT&CK

### Técnica Principal

**T1098 — Account Manipulation**

**Tática**

- Persistence

Essa técnica descreve atividades relacionadas à criação, modificação ou manipulação de contas para obtenção ou manutenção de acesso privilegiado.

### Técnica Associada

Durante a alteração do grupo, o Wazuh também apresentou associação com:

**T1484 — Domain Policy Modification**

Essa associação foi gerada automaticamente pela regra do Wazuh e deve sempre ser analisada dentro do contexto do evento.

---

## Evidências

As evidências deste caso encontram-se em:

```text
evidencias/caso01/
```

Arquivos:

- 01-4720-conta-criada.png
- 02-4688-processo-criado.png
- 03-4732-administradores.png

As capturas demonstram todas as etapas da atividade e sua detecção pelo Wazuh.

---

## Resultado

Foi possível identificar:

- Computador afetado;
- Endereço IP;
- Usuário responsável;
- Conta criada;
- Processo executado;
- Linha de comando utilizada;
- Eventos de segurança do Windows;
- Regras acionadas pelo Wazuh;
- Alteração de privilégios da conta.

---

## Conclusão

O Caso 01 demonstrou como o Wazuh pode ser utilizado para detectar e investigar atividades relacionadas à criação de contas e alteração de privilégios em ambientes Windows.

A correlação dos eventos **4688**, **4720** e **4732** permitiu reconstruir toda a sequência da atividade, desde a execução do comando até a inclusão da conta no grupo **Administradores**.

Esse tipo de investigação evidencia a importância da correlação de eventos para identificar alterações críticas de segurança e validar se a atividade realizada é legítima ou potencialmente maliciosa.

---

**Status:** Concluído

**Ambiente:** Laboratório controlado

**Resultado:** Atividade detectada, correlacionada e investigada com sucesso.

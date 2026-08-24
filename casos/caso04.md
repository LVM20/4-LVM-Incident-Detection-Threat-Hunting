# Caso 04 — Reconhecimento Interno via PowerShell no PC-TI

## 1. Contexto

Durante a atividade de **Threat Hunting** no ambiente da **LVM Technologies**, foi realizada uma investigação sobre atividades executadas pela conta **`suporte.ti`** no endpoint **PC-TI** (`10.10.10.22`).

O objetivo foi analisar uma sequência de autenticações e processos executados através do **PowerShell**, verificando se o comportamento apresentava características compatíveis com **reconhecimento interno do ambiente corporativo**.

---

## 2. Hipótese de Investigação

A hipótese analisada foi a possibilidade de utilização de ferramentas nativas do Windows para obter informações sobre o sistema e a infraestrutura interna.

Foram considerados relevantes:

* identificação do contexto do usuário;
* identificação do equipamento;
* consultas de resolução de nomes;
* descoberta de componentes da infraestrutura;
* execução de ferramentas através do PowerShell;
* relação entre autenticação e criação de processos.

Esse comportamento pode ocorrer durante atividades administrativas legítimas, mas também pode estar presente durante fases de **Discovery** após o comprometimento de um endpoint.

---

## 3. Ambiente Investigado

| Campo                      | Informação        |
| -------------------------- | ----------------- |
| Endpoint                   | `PC-TI`           |
| IP                         | `10.10.10.22`     |
| Domínio                    | `LVM`             |
| Usuário investigado        | `suporte.ti`      |
| Hostname                   | `PC-TI.lvm.local` |
| Sistema                    | Windows           |
| Canal                      | Security          |
| Principal evento analisado | Event ID `4688`   |

---

## 4. Eventos de Autenticação

Durante a investigação foram identificados eventos **Event ID 4624**, indicando autenticações bem-sucedidas associadas à conta `suporte.ti`.

### Logon Type 2 — Interactive

Foi identificado:

```text
Event ID: 4624
Logon Type: 2
Usuário: suporte.ti
Workstation: PC-TI
Target Logon ID: 0x4922ef
Logon Process: User32
Processo: svchost.exe
```

O **Logon Type 2** corresponde a um logon interativo.

Esse evento demonstra a existência de uma sessão interativa associada à conta `suporte.ti` no endpoint investigado.

---

### Logon Type 7 — Unlock

Também foi identificado:

```text
Event ID: 4624
Logon Type: 7
Usuário: suporte.ti
Workstation: PC-TI
Target Logon ID: 0x4c6ddd
Processo: lsass.exe
```

O **Logon Type 7** corresponde ao desbloqueio de uma sessão previamente existente.

Isoladamente, esse comportamento é compatível com a utilização normal da estação de trabalho.

---

## 5. Execução de Processos

Os eventos **Event ID 4688** permitiram identificar processos executados no contexto investigado.

Os eventos apresentaram:

```text
Usuário: suporte.ti
Domínio: LVM
Host: PC-TI.lvm.local
Processo pai:
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

A partir dessa sessão foram identificadas ferramentas nativas do Windows utilizadas para reconhecimento.

---

## 6. Execução de whoami.exe

Foi identificado:

```text
Novo processo:
C:\Windows\System32\whoami.exe
```

Command Line:

```text
"C:\Windows\system32\whoami.exe"
```

O `whoami.exe` é uma ferramenta nativa utilizada para identificar o contexto da conta atualmente utilizada.

A execução através do PowerShell pode ser legítima em atividades administrativas, porém também pode aparecer durante atividades de reconhecimento após um possível comprometimento.

---

## 7. Consulta ao Controlador de Domínio

Outro evento relevante apresentou:

```text
Novo processo:
C:\Windows\System32\nslookup.exe
```

Command Line:

```text
"C:\Windows\system32\nslookup.exe" DC01
```

Processo pai:

```text
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

O comando:

```text
nslookup DC01
```

realiza uma consulta de resolução de nome para o host **DC01**.

No laboratório, o **DC01** exerce a função de **Domain Controller**, tornando essa consulta relevante para a investigação.

A atividade demonstra que a conta investigada realizou uma consulta direcionada a um componente importante da infraestrutura corporativa.

---

## 8. Correlação da Cadeia de Processos

A atividade observada pode ser representada da seguinte forma:

```text
suporte.ti
    │
    ▼
powershell.exe
    │
    ├──► whoami.exe
    │
    └──► nslookup.exe DC01
```

A relação entre os processos foi identificada através dos campos presentes nos eventos `4688`, principalmente:

```text
subjectUserName
parentProcessName
newProcessName
commandLine
```

Essa relação permitiu determinar que as ferramentas foram executadas a partir do PowerShell.

---

## 9. Análise do Comportamento

A combinação observada apresenta características compatíveis com **reconhecimento interno**.

O comportamento pode ser resumido como:

```text
Identificação do contexto
        ↓
     whoami.exe
        ↓
Consulta à infraestrutura
        ↓
  nslookup.exe DC01
```

A utilização do PowerShell como processo pai merece atenção, pois o PowerShell pode ser utilizado tanto em administração legítima quanto em atividades de pós-exploração.

Entretanto, os eventos analisados não demonstraram, isoladamente:

* execução de malware;
* persistência;
* criação de usuários;
* elevação de privilégios;
* exfiltração de dados;
* execução de payload;
* comprometimento confirmado do domínio;
* conexão externa maliciosa.

Dessa forma, a atividade foi classificada como **suspeita/relevante para investigação**, mas não como incidente confirmado.

---

## 10. Eventos Benignos Analisados

Durante a investigação também foram encontrados eventos `4624` relacionados à conta de computador `PC-TI$` e ao contexto `SYSTEM`.

Exemplo:

```text
Event ID: 4624
Logon Type: 5
Conta: PC-TI$
Target: SYSTEM
Processo: services.exe
Logon ID: 0x3E7
```

O **Logon Type 5** corresponde a um logon realizado por um serviço.

Esse comportamento foi considerado normal para o funcionamento do sistema e não foi utilizado como evidência de comprometimento.

Essa etapa demonstra a importância de diferenciar eventos esperados de atividades potencialmente suspeitas durante o Threat Hunting.

---

## 11. Avaliação de Risco

### Classificação

**Suspeito / Requer investigação adicional**

### Fatores que aumentaram a relevância

* Conta de usuário identificada: `suporte.ti`;
* execução de ferramentas nativas;
* PowerShell como processo pai;
* utilização de `whoami.exe`;
* consulta direcionada ao `DC01`;
* correlação entre autenticação e criação de processos.

### Fatores que reduziram a confiança de comprometimento

* ferramentas utilizadas possuem finalidade administrativa legítima;
* ausência de malware identificado;
* ausência de persistência observada;
* ausência de elevação de privilégio observada;
* ausência de evidência de exfiltração;
* conjunto de eventos insuficiente para confirmar comprometimento.

---

## 12. Próximas Ações de Investigação

Em um ambiente corporativo real, seriam realizadas as seguintes verificações:

1. Correlacionar os eventos `4688` com os eventos `4624` através dos Logon IDs.
2. Procurar outros processos executados pela conta `suporte.ti`.
3. Identificar outros comandos de reconhecimento.
4. Verificar acessos ao `DC01`.
5. Verificar acessos a outros endpoints do domínio.
6. Procurar falhas de autenticação anteriores.
7. Verificar conexões de rede realizadas após os comandos.
8. Procurar criação ou alteração de contas.
9. Verificar alterações em grupos privilegiados.
10. Procurar eventos adicionais de PowerShell.
11. Verificar possíveis conexões externas.
12. Correlacionar os eventos com outros alertas do Wazuh.

---

## 13. MITRE ATT&CK

O comportamento observado é compatível principalmente com técnicas da tática **Discovery**.

### Técnica relacionada

**T1033 — System Owner/User Discovery**

Relacionada à execução de:

```text
whoami.exe
```

para identificação do usuário e contexto atual.

### Técnica relacionada

**T1016 — System Network Configuration Discovery**

A consulta de informações relacionadas à infraestrutura e resolução de nomes pode fazer parte de atividades de descoberta de rede.

A associação MITRE deve ser interpretada como **contextual**, não como confirmação de atividade maliciosa.

---

## 14. Evidências

Foram registradas as seguintes evidências:

### Evidência 01 — Logon Type 2

```text
01-logon_suporte_ti_type2.png
```

Demonstra a autenticação interativa da conta `suporte.ti`.

### Evidência 02 — Logon Type 7

```text
02-logon_suporte_ti_type7.png
```

Demonstra o desbloqueio da sessão associada à conta.

### Evidência 03 — whoami.exe

```text
03-whoami_powershell.png
```

Demonstra a execução de `whoami.exe` através do PowerShell.

### Evidência 04 — nslookup DC01

```text
04-nslookup_dc01.png
```

Demonstra a consulta de resolução de nome direcionada ao `DC01`.

---

## 15. Resultado do Caso

```text
Classificação: Suspeito / Requer investigação adicional
Severidade: Média
Endpoint: PC-TI
IP: 10.10.10.22
Usuário: suporte.ti
Event IDs: 4624 / 4688
```

A atividade foi detectada, analisada e contextualizada através dos eventos de autenticação e criação de processos.

---

## 16. Conclusão

A investigação identificou atividade executada pela conta **`suporte.ti`** no endpoint **PC-TI**, incluindo a execução de ferramentas nativas do Windows através do PowerShell.

Entre os eventos observados destacam-se:

```text
whoami.exe
```

e:

```text
nslookup.exe DC01
```

A análise dos eventos `4688` permitiu identificar o usuário, processo pai, processo filho e, quando disponível, a linha de comando executada.

Os eventos `4624` forneceram o contexto de autenticação da conta, incluindo **Logon Type 2** e **Logon Type 7**.

A combinação dos eventos apresenta características compatíveis com reconhecimento interno, especialmente pela consulta direcionada ao controlador de domínio `DC01`.

Apesar disso, não foram identificadas evidências suficientes para confirmar comprometimento da conta, do endpoint ou do domínio.

O caso demonstra a importância da correlação entre **autenticação, criação de processos, processo pai/filho e command line** para identificar comportamentos potencialmente relacionados à fase de Discovery de uma intrusão.

**Status:** Concluído

**Resultado:** Atividade detectada, contextualizada e classificada como suspeita, sem confirmação de comprometimento.


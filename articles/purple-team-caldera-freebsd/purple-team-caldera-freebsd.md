# Purple Team com MITRE Caldera no FreeBSD: a pesquisa por trás da palestra

## Introdução

Na BHack Conference 2026 apresentei, com o Gabriel Guedes, a palestra **Purple Team - Mitre Caldera & BSD**, pela BSD TRUST. A primeira parte da palestra percorre o ciclo de purple team: inteligência, planejamento, execução, análise, melhoria, re-teste e métricas. A segunda parte, assunto deste artigo, mostra uma operação de red team de ponta a ponta feita a partir de um FreeBSD: o MITRE Caldera emulando o adversário, um agente de pentest guiado por LLM (o ARTEX) e o RedOps, a plataforma de pentest da BSD TRUST, todos contra uma empresa fictícia montada para isso, a BSDCorp.

Os slides em PDF, os dois laboratórios e o diário completo da pesquisa estão no repositório [palestras-eventos](https://github.com/fernandobortotti/palestras-eventos/tree/main/palestras/bhack-2026-purple-team-caldera-freebsd). Os laboratórios sobem do zero com um único comando, `./lab.sh subir`.

> **Aviso:** o laboratório é intencionalmente vulnerável e todo o conteúdo tem finalidade exclusivamente educacional. Rode apenas em rede isolada e nunca aponte as ferramentas para sistemas sem autorização por escrito.

## Objetivos

- Mostrar o FreeBSD como **plataforma de ataque**, e não só como alvo: a VM faz o papel da VPS do operador, com o C2, o arsenal e o isolamento que o próprio sistema oferece (jails, ZFS, `pf`).
- Usar o **MITRE ATT&CK** como fio condutor e o **MITRE Caldera** como estudo de caso de emulação de adversário: cada passo da operação é uma técnica, e cada técnica vira uma *ability* rastreável e repetível.
- Montar um alvo **realista**: software real, falhas reais e os dois erros de configuração mais comuns em incidentes, senha reaproveitada e confiança implícita, em vez de vulnerabilidades escritas só para o workshop.
- Comparar a **emulação planejada** (Caldera) com **agentes autônomos** de pentest (o ARTEX e o RedOps).
- Registrar tudo, inclusive o que quebrou. O método vale tanto quanto o resultado.

## O laboratório

São duas VMs no mesmo hypervisor. A **freebsd-redteam** (FreeBSD 15.1, raiz em ZFS) roda o Caldera 5.3.0, instalado pelo pacote oficial `security/caldera`, e o arsenal de recon, também pelo `pkg`. A **bsdcorp** (Debian 13) é o servidor da empresa: oito containers Docker em três redes, com um único ponto de passagem entre a parte exposta e a interna.

![Rede da BSDCorp](img/rede-bsdcorp.png)

De fora, o atacante só enxerga duas portas: a do TeamPass, um gerenciador de senhas, e a da API VAmPI. O caminho até os dados é este:

![A cadeia de ataque](img/cadeia-de-ataque.png)

1. **Recon na VAmPI**: o endpoint `/users/v1/_debug` devolve usuários e senhas em texto puro, sem autenticação, incluindo `admin` / `pass1`.
2. **Acesso inicial pelo TeamPass 3.1.4.30**: RCE não autenticado ([GHSA-988j-pf6f-2m2r](https://github.com/nilsteampassnet/TeamPass/security/advisories/GHSA-988j-pf6f-2m2r), CVSS 9.8, corrigido na 3.2.3.1). O container do TeamPass é o pivô: é o único que está nas três redes.
3. **Lateral no financeiro**: a funcionária `ana` reusa no SSH a senha que a VAmPI vazou (T1078, T1021.004).
4. **Lateral no TI**: o `carlos` usa uma senha fraca.
5. **Chave privada sem passphrase** no `~/.ssh` do `carlos` (T1552.004).
6. **Root no servidor de backup**: a chave entra como `backupadm`, que tem `sudo` sem senha (T1548.003).
7. **Share anônimo no Samba 4.6.3**, a mesma versão do SambaCry (CVE-2017-7494): um `backup_db.conf` esquecido traz a senha de root do banco (T1039).
8. **Exfiltração** da tabela `clientes` do MariaDB, o objetivo final (T1005, T1041).

O formato do fluxo foi inspirado no relatório de red team da CISA, o [AA24-326A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-326a).

## A operação no Caldera

A cadeia virou o adversary **"BSDCorp - cadeia completa v2"**: oito abilities, planner `atomic` (executa na ordem da kill chain) e um único agente Sandcat, plantado no pivô logo depois do RCE. As abilities de serviço disparam a partir dele contra a rede interna, exatamente como um atacante opera a partir de um único host comprometido.

O que faz a cadeia andar sozinha é o grafo de *facts*. O fact source semeia só o mínimo: a faixa da rede interna e a senha fraca do `carlos`. A senha `pass1`, a chave `id_ed25519` e a senha do banco são **coletadas** pela própria operação, pelos *parsers* das abilities, e cada ability só dispara quando os facts de que precisa já existem. No fim, o plugin Debrief desenha o caminho em técnicas ATT&CK:

![Técnicas ATT&CK da operação, no Debrief](img/debrief-tecnicas.png)

Na palestra, os oito passos terminaram com sucesso, com um único agente. A mesma operação foi repetida do zero na versão automatizada do laboratório, com o mesmo resultado.

## Achados

### 1. O Caldera roda no FreeBSD, mas não de fábrica

O port `security/caldera` existe e funciona, e os agentes Sandcat e Manx **compilam nativamente para FreeBSD**, sem nenhuma mudança de código. Mas instalar o pacote não basta. Estes foram os problemas que encontramos, todos registrados com comando e saída no [diário da pesquisa](https://github.com/fernandobortotti/palestras-eventos/blob/main/palestras/bhack-2026-purple-team-caldera-freebsd/labs/freeBSD-redteam/docs/config_caldera_troubleshooting.md):

| Sintoma | Causa | Correção |
|---|---|---|
| `pkg install` do Caldera falha | a imagem oficial da VM vem com cerca de 6 GB e o Caldera puxa umas 234 dependências | disco maior (o `growfs` estende o pool no primeiro boot) |
| `update-agents.sh` acusa "Permission denied" | o port instala `go1XX`, mas os scripts chamam `go` | symlink `/usr/local/bin/go` |
| `server.py` não sobe | o port não declara a dependência `py-rich` | instalar o pacote |
| o servidor cai ao subir com `ENETUNREACH` | ele se conecta a si mesmo em `0.0.0.0:7012`; o Linux trata `connect()` para `0.0.0.0` como `127.0.0.1`, o FreeBSD segue a semântica estrita e recusa | websocket em `127.0.0.1` |
| abilities com saída vazia, HTTP 500 ao salvar adversaries | os diretórios de `data/` vêm como `root:wheel`, e o serviço roda como `caldera` | dono certo na árvore |
| comandos multilinha quebram | o Caldera remove as quebras de linha antes de executar (`decode_bytes` e `Agent.replace`) | todo comando em uma linha, com `;` |
| grafo do Debrief todo preto | `getElementById('#unknown-img')` no `graph.js` do plugin | tirar o `#` |
| (dez/2026) API v2 responde 500 em quase tudo | o pacote atual traz o `aiohttp-security` 0.5, que guarda a política de identidade sob um `web.AppKey`, e o Caldera procura uma chave de texto | uma linha no `auth_svc.py` |

O achado mais interessante é o do `0.0.0.0`: uma diferença real de semântica de sockets entre os dois kernels, que só aparece rodando o software no FreeBSD. O mais traiçoeiro é o da API: o `server.py` silencia os loggers de terceiros, então o erro não aparece no log nem com `--log DEBUG`, e o traceback só apareceu rodando o servidor por um *wrapper* que mantinha os loggers do aiohttp ligados.

### 2. O agente de LLM foi além do roteiro

Enquanto o Caldera executava a cadeia planejada, o [ARTEX](https://github.com/BaaRai/ARTEX), uma plataforma de pentest autônomo guiada por LLM, explorou por conta própria. Pedimos só o mapa da rede, e ele montou a topologia a partir do que explorou: 15 nós, 4 sub-redes e 6 hosts comprometidos na contagem dele, com IPs e redes que batem com o `docker-compose` do laboratório.

![Topologia montada pelo ARTEX](img/artex-topologia.png)

Ele também decifrou sozinho o cofre do TeamPass (criptografia Defuse) e recuperou uma chave privada RSA 4096 guardada lá, o que não estava no plano. Por outro lado, um agente assim faz muito barulho na rede. É um atacante que improvisa, e é contra esse tipo de atacante que o blue team precisa treinar.

Há também um lado menos confortável, e preferimos contar. Rodamos um clone do ARTEX, compilado nativamente no FreeBSD, sem sandbox, sem auditar o código e com o LLM num provedor externo (DeepSeek): tudo o que o agente viu foi para o provedor. Isso pesa mais porque, segundo o BleepingComputer (outubro de 2026), citando a CrowdStrike, o ARTEX foi usado em ataques a bancos sul-coreanos, com a ressalva de que as autoridades locais ainda não tinham confirmado o caso. No repositório deixei uma proposta de configuração mais segura.

### 3. O RedOps no mesmo alvo

O RedOps, a plataforma de pentest da BSD TRUST, rodou contra a mesma BSDCorp. O painel acompanha o teste em tempo real, fase a fase (reconhecimento, enumeração, testes ativos, pós-exploração e relatório), e mede a cobertura de um checklist de testes. No momento da captura, com 96% da execução concluída, ele tinha feito 222 dos 257 testes do checklist (86% de cobertura) e mapeado **30 vulnerabilidades, 3 delas críticas**.

![Painel do RedOps durante o teste da BSDCorp](img/redops-painel.png)

A cobertura por família mostra onde o checklist ainda tinha lacunas, como validação de entrada, classes modernas de vulnerabilidade e autenticação, e onde já tinha fechado 100%: recon, configuração e deploy, perfil e superfície.

![Cobertura do checklist por família](img/redops-cobertura.png)

O RedOps não é open source. Para conhecer, fale com a BSD TRUST em contato@bsdtrust.com.

### 4. O que só apareceu ao automatizar

Para publicar, transformei o laboratório num script, e isso expôs problemas que não aparecem quando tudo é feito à mão numa VM que já existe:

- **Os arquivos de ability versionados não eram os que rodaram.** As abilities da operação foram criadas pela API, dentro da VM. As cópias no repositório tinham YAML inválido em quatro arquivos (um `name: Remote Services: SSH` sem aspas, que o PyYAML recusa) e comando multilinha em dois. O adversary e o fact source só existiam na VM.
- **Os IPs dos containers dependiam da ordem de subida** do Docker, e as abilities apontam para eles.
- **As imagens cloud têm pegadinhas.** A do FreeBSD 15.1 atualiza o sistema base no primeiro boot e reinicia, o que derrubava a VM criada com a opção `--cloud-init` do `virt-install`. A do Debian 13 entra em loop de boot se a VM não tiver dispositivo de vídeo.
- **O pacote do Caldera mudou entre novembro e dezembro.** Além da API quebrada, a árvore passou a vir `root:wheel` e os agentes pré-compilados deixaram de incluir o FreeBSD.

A lição: o que não está automatizado não está provado reproduzível. Um laboratório que só funciona na VM de quem o montou é um registro, não um laboratório.

## Melhorias

- **O laboratório em um comando.** O `./lab.sh subir` cria as duas VMs a partir das imagens oficiais, com o checksum conferido, como clones ligados; configura tudo por cloud-init e provisiona por SSH. Não há imagem pronta: chaves e senhas são geradas na máquina de quem roda. O TeamPass, que antes exigia o wizard à mão, é instalado automaticamente pelo mesmo fluxo HTTP do instalador. O Caldera sobe com credenciais aleatórias, em vez do `admin/admin` do modo `--insecure`. Os payloads das abilities de coleta e exfiltração saem com o mesmo SHA256 em qualquer máquina. Validei do zero: `subir`, `agente` e `operacao`, com os oito passos da cadeia.
- **Uma configuração mais segura para o ARTEX.** Auditoria antes de rodar (versão fixada, `go mod verify`, `govulncheck`, revisão dos endpoints embutidos no código), isolamento (o sandbox oficial das versões novas numa VM Linux dedicada ou, no FreeBSD, uma VM ou jail separada do C2), allowlist de saída com o `pf` filtrando por usuário, chave de LLM exclusiva do laboratório, de preferência um modelo local, e os controles do próprio ARTEX: escopo, aprovação humana e orçamento por tarefa.
- **Próximos passos.** A camada blue team, que fecha o *purple*: Wazuh, Suricata e Falco no host da BSDCorp, um agente azul do Caldera e uma matriz de cobertura por técnica (detectou? com qual sensor? em quanto tempo?). Também quero o Caldera numa jail dedicada, com TLS, e reportar ao mantenedor do port o problema do `aiohttp-security`.

## Conclusão

Vale a pena usar FreeBSD no red team? Para nós, sim, com ressalvas. As vantagens são reais: jails e ZFS (um snapshot ou um boot environment voltam o laboratório em segundos), o `pf` com sintaxe limpa para redirecionadores, o ecossistema Go compilando nativo (nuclei, httpx, subfinder, katana, ffuf) e um sistema que fica fora do radar de muita detecção afinada para Windows e Linux. Os desafios também são reais: ferramentas que não compilam (o dalfox virou Rust; o Playwright não tem build para FreeBSD), builds web modernos que quebram (o Turbopack não tem binding nativo, e o contorno é o `next build --webpack`), scripts que supõem as ferramentas GNU e um port que muda entre revisões. Rodar fora do nicho tem custo, e documentar esse custo fez parte do resultado.

## Referências

- Slides, laboratórios e diário da pesquisa: [palestras-eventos / bhack-2026-purple-team-caldera-freebsd](https://github.com/fernandobortotti/palestras-eventos/tree/main/palestras/bhack-2026-purple-team-caldera-freebsd)
- [MITRE Caldera](https://caldera.mitre.org/) e o port [`security/caldera`](https://www.freshports.org/security/caldera)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [TeamPass, GHSA-988j-pf6f-2m2r](https://github.com/nilsteampassnet/TeamPass/security/advisories/GHSA-988j-pf6f-2m2r)
- [VAmPI](https://github.com/erev0s/VAmPI) e [Vulhub, samba/CVE-2017-7494](https://github.com/vulhub/vulhub/tree/master/samba/CVE-2017-7494)
- [ARTEX](https://github.com/BaaRai/ARTEX)
- [CISA, Advisory AA24-326A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-326a)
- CrowdStrike, via BleepingComputer (Bill Toulas, 5 e 10 de outubro de 2026): o ARTEX em ataques a bancos sul-coreanos

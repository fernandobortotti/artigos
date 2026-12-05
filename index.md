---
layout: default
---

<div class="hero" markdown="1">

<p class="prompt">whoami</p>

# Crônicas de Hacknagem

Sou o **Fernando Bortotti**, operador de **red team** e pesquisador de segurança ofensiva. Este é o meu caderno público de pesquisa: aqui compartilho artigos, *write-ups* e vulnerabilidades com o propósito de difundir conhecimento na área de segurança da informação.

Os temas vão de **red team** e análise de vulnerabilidades a **bug bounty**, análise de malware e CTFs. <span class="blink">_</span>

[~/sobre](sobre.md) &middot; [~/cves](articles/cves/cves-pgadmin.md) &middot; [github](https://github.com/fernandobortotti) &middot; [linkedin](https://www.linkedin.com/in/fbortotti/)

</div>

<div class="callout cves" markdown="1">

### CVEs publicadas

Vulnerabilidades que reportei de forma responsável e que receberam identificadores **CVE** oficiais — seis no **pgAdmin 4** e três em plugins WordPress (**SupportCandy**, **GiveWP** e **Simply Schedule Appointments**):

<span class="badge crit">9.3 Stored XSS</span> <span class="badge crit">9.0 RCE</span> <span class="badge high">8.1 Path Traversal</span> <span class="badge high">7.2 Stored XSS</span> <span class="badge high">7.0 RCE</span> <span class="badge med">6.5 Auth Bypass</span> <span class="badge med">5.4 Broken Access Control</span> <span class="badge med">5.3 Broken Access Control</span> <span class="badge low">3.5 HTML Injection</span>

→ [As 6 CVEs do pgAdmin 4](articles/cves/cves-pgadmin.md) · [SupportCandy](articles/cves/cve-2026-133411-stored-xss-supportcandy.md) · [GiveWP](articles/cves/cve-2026-141048-givewp-recibo-sem-auth.md) · [Simply Schedule Appointments](articles/cves/cve-2026-138497-ssa-agendamentos.md)

</div>

<div class="post-list" markdown="1">

## CVEs

1. [Visão geral — As 6 CVEs que encontrei no pgAdmin 4](articles/cves/cves-pgadmin.md)
    - Resumo das seis vulnerabilidades que reportei de forma responsável no pgAdmin 4 e que foram publicadas oficialmente no cve.org, com impacto, versões afetadas e correção de cada uma.

2. [CVE-2026-12048 — Stored XSS via `html-react-parser`](articles/cves/cve-2026-12048-stored-xss-html-react-parser.md) <span class="badge crit">9.3 CRÍTICA</span>
    - Um servidor PostgreSQL malicioso (ou um objeto com nome forjado) injeta HTML arbitrário no DOM do pgAdmin, permitindo phishing dentro da própria interface.

3. [CVE-2026-12046 — RCE pré-autenticado no SQL Editor](articles/cves/cve-2026-12046-rce-sqleditor-sem-auth.md) <span class="badge crit">9.0 CRÍTICA</span>
    - Duas rotas sem `@pga_login_required` alcançam um `pickle.loads` sobre dados de sessão, abrindo caminho para execução remota de código.

4. [CVE-2026-7819 — Escrita arbitrária via symlink no File Manager](articles/cves/cve-2026-7819-path-traversal-symlink.md) <span class="badge high">8.1 ALTA</span>
    - O uso de `abspath` em vez de `realpath` permite escapar do diretório de armazenamento por link simbólico e escrever em qualquer caminho acessível ao processo.

5. [CVE-2026-7818 — RCE via desserialização insegura de sessões](articles/cves/cve-2026-7818-desserializacao-sessao.md) <span class="badge high">7.0 ALTA</span>
    - O gerenciador de sessões desserializava arquivos com `pickle` antes de qualquer verificação de integridade HMAC.

6. [CVE-2026-7820 — Bypass do bloqueio de conta](articles/cves/cve-2026-7820-bypass-lockout.md) <span class="badge med">6.5 MÉDIA</span>
    - A rota `/login` padrão do Flask-Security ignorava a coluna `locked`, derrotando a proteção contra força bruta.

7. [CVE-2026-12047 — HTML injection no módulo Cloud Deployment](articles/cves/cve-2026-12047-html-injection-cloud.md) <span class="badge low">3.5 BAIXA</span>
    - Texto de exceções dos SDKs de nuvem era refletido sem escape no Cloud Wizard, permitindo injeção de HTML.

### SupportCandy (WordPress)

1. [CVE-2026-133411 — Stored XSS não autenticado via anexo de chamado](articles/cves/cve-2026-133411-stored-xss-supportcandy.md) <span class="badge high">7.2 ALTA</span>
    - No plugin de helpdesk SupportCandy, um visitante sem conta injeta script por um anexo de chamado. Afeta todas as versões até a 3.5.6; a correção entrou na 3.5.7. Publicada em 2 de dezembro de 2026, com crédito de *finder*.

### GiveWP (WordPress)

1. [CVE-2026-141048 — Leitura de recibo de doação sem autenticação](articles/cves/cve-2026-141048-givewp-recibo-sem-auth.md) <span class="badge med">5.3 MÉDIA</span>
    - Um visitante sem conta lia recibos de doação no GiveWP. Afeta as versões anteriores à 4.20.0.1. Creditada via CNA da Patchstack; o registro no cve.org é de 5 de dezembro de 2026.

### Simply Schedule Appointments (WordPress)

1. [CVE-2026-138497 — Acesso aos agendamentos de outro cliente](articles/cves/cve-2026-138497-ssa-agendamentos.md) <span class="badge med">5.4 MÉDIA</span>
    - Um usuário autenticado de baixo privilégio alcançava agendamentos de outro cliente limpando o e-mail da própria conta antes de trocá-lo. Corrigida na 1.6.13.13. Creditada via CNA da Patchstack.

## Red team e purple team

1. [Purple Team com MITRE Caldera no FreeBSD: a pesquisa por trás da palestra](articles/purple-team-caldera-freebsd/purple-team-caldera-freebsd.md)
    - Os bastidores da palestra na BHack Conference 2026: o FreeBSD como plataforma de red team, o laboratório BSDCorp, a operação de oito passos no MITRE Caldera, o que o ARTEX e o RedOps encontraram e o que só apareceu ao automatizar tudo.

## Análise estática de Malware

1. [Análise estática de uma variante do Agent Tesla](articles/analise-malware/analise_estatica_agenttesla.md)
    - A análise estática é fundamental para compreender o funcionamento de um malware sem executá-lo, permitindo examinar sua estrutura, fluxo de controle e artefatos embutidos. Aqui essa metodologia foi aplicada para dissecar o Agent Tesla, revelando suas camadas de ofuscação e cadeia de carregamento.

## Ensaios e análises

1. [Ensaio sobre Campanha de Phishing Direcionada a Pessoa Jurídica (PJ) no Brasil - Parte I](articles/ensaio-sobre-campanha-phishing-contra-pj/ensaio.md)
    - Mapeamento de uma campanha de phishing no Brasil direcionada a PJ, que se inicia com e-mails falsos de órgãos municipais, induzindo à instalação de extensões maliciosas no Chrome para roubo de credenciais e dados.

## Bug Bounty

1. [Possível Vulnerabilidade no Steam Remote](articles/steam/steamRemote.md)
    - Uma análise aprofundada de uma possível vulnerabilidade no Steam Remote Play: como a falha pode ser explorada e as medidas recomendadas para mitigação.

2. [SQL Injection Time-Based Blind](articles/bughunt/SQLiTimeBasedBlind.md)
    - Exploração de uma vulnerabilidade de SQL Injection Time-Based Blind encontrada na API de um programa privado de bug bounty.

## CTF

1. [Resolução da máquina Different CTF](articles/tryhackme/DifferentCTF.md)
    - Solução da máquina do TryHackMe explorando a vulnerabilidade do PwnKit para escalação de privilégio.

## Dicas

1. [Explorando Técnicas de Redirecionamento de Tráfego para o Burp Suite!](articles/burp/redirectBurp.md)
    - Técnica para redirecionar o tráfego de uma interface diretamente para o Burp Suite, permitindo analisar requisições feitas por ferramentas de pentest ou scripts personalizados que normalmente passariam despercebidas.

</div>

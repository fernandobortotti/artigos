---
layout: default
title: Sobre
description: Fernando Bortotti, operador de red team e pesquisador de segurança ofensiva
---

# Sobre mim

<div class="hero digitando" markdown="1">

<p class="prompt">whoami</p>

Olá! Sou o **Fernando Bortotti**, operador de **red team** e pesquisador de segurança ofensiva. Simulo adversários reais para encontrar e explorar falhas antes que alguém as use de verdade, sempre com o mesmo objetivo: ajudar a corrigi-las.

Este blog é o meu caderno público de pesquisa. Aqui documento técnicas, *write-ups* e as vulnerabilidades que encontro, para compartilhar o que aprendo com a comunidade de segurança.

</div>

## O que eu faço

- **Red team e simulação de adversários:** emulação de ameaças, pós-exploração e movimentação lateral, sempre com foco nos objetivos de negócio.
- **Pesquisa de vulnerabilidades:** análise de código, *fuzzing* e revisão manual de aplicações em busca de falhas exploráveis.
- **Bug bounty e web hacking:** caça a vulnerabilidades em aplicações e APIs, como SQLi, XSS, desserialização, *path traversal* e falhas de autenticação.
- **Análise de malware:** análise estática e dinâmica para entender cadeias de carregamento e técnicas de ofuscação.
- **Palestras:** levo a pesquisa para eventos, como a BHack Conference 2026, com o material aberto no [GitHub](https://github.com/fernandobortotti/palestras-eventos).

## CVEs publicadas

As vulnerabilidades que reportei de forma responsável e que receberam identificadores CVE oficiais.

### pgAdmin 4

Seis falhas na ferramenta de administração do PostgreSQL, creditadas via CNA do projeto PostgreSQL:

<div class="post-list" markdown="1">

| CVE | Tipo | Severidade | Análise |
|-----|------|------------|---------|
| [CVE-2026-12048](https://www.cve.org/CVERecord?id=CVE-2026-12048) | Stored XSS | <span class="badge crit">9.3 CRÍTICA</span> | [ler](articles/cves/cve-2026-12048-stored-xss-html-react-parser.md) |
| [CVE-2026-12046](https://www.cve.org/CVERecord?id=CVE-2026-12046) | Auth ausente + RCE (pickle) | <span class="badge crit">9.0 CRÍTICA</span> | [ler](articles/cves/cve-2026-12046-rce-sqleditor-sem-auth.md) |
| [CVE-2026-7819](https://www.cve.org/CVERecord?id=CVE-2026-7819) | Path traversal via symlink | <span class="badge high">8.1 ALTA</span> | [ler](articles/cves/cve-2026-7819-path-traversal-symlink.md) |
| [CVE-2026-7818](https://www.cve.org/CVERecord?id=CVE-2026-7818) | Desserialização insegura (RCE) | <span class="badge high">7.0 ALTA</span> | [ler](articles/cves/cve-2026-7818-desserializacao-sessao.md) |
| [CVE-2026-7820](https://www.cve.org/CVERecord?id=CVE-2026-7820) | Bypass de bloqueio de conta | <span class="badge med">6.5 MÉDIA</span> | [ler](articles/cves/cve-2026-7820-bypass-lockout.md) |
| [CVE-2026-12047](https://www.cve.org/CVERecord?id=CVE-2026-12047) | HTML injection | <span class="badge low">3.5 BAIXA</span> | [ler](articles/cves/cve-2026-12047-html-injection-cloud.md) |

</div>

Veja também a [visão geral das 6 CVEs do pgAdmin 4](articles/cves/cves-pgadmin.md).

### SupportCandy (WordPress)

Falha de stored XSS não autenticado no plugin de helpdesk, creditada via CNA da Wordfence. Publicada em 2 de dezembro de 2026.

<div class="post-list" markdown="1">

| CVE | Tipo | Severidade | Análise |
|-----|------|------------|---------|
| [CVE-2026-133411](https://www.cve.org/CVERecord?id=CVE-2026-133411) | Stored XSS | <span class="badge high">7.2 ALTA</span> | [ler](articles/cves/cve-2026-133411-stored-xss-supportcandy.md) |

</div>

### GiveWP (WordPress)

Leitura de recibo de doação sem autenticação, creditada via CNA da Patchstack. O registro no cve.org é de 5 de dezembro de 2026.

<div class="post-list" markdown="1">

| CVE | Tipo | Severidade | Análise |
|-----|------|------------|---------|
| [CVE-2026-141048](https://www.cve.org/CVERecord?id=CVE-2026-141048) | Autorização ausente | <span class="badge med">5.3 MÉDIA</span> | [ler](articles/cves/cve-2026-141048-givewp-recibo-sem-auth.md) |

</div>

### Simply Schedule Appointments (WordPress)

Acesso aos agendamentos de outro cliente, creditada via CNA da Patchstack. O registro no cve.org é de 5 de dezembro de 2026.

<div class="post-list" markdown="1">

| CVE | Tipo | Severidade | Análise |
|-----|------|------------|---------|
| [CVE-2026-138497](https://www.cve.org/CVERecord?id=CVE-2026-138497) | Autorização ausente | <span class="badge med">5.4 MÉDIA</span> | [ler](articles/cves/cve-2026-138497-ssa-agendamentos.md) |

</div>

> Busca oficial: [cve.org → "bortotti"](https://www.cve.org/CVERecord/SearchResults?query=bortotti)

## Contato

<div class="callout" markdown="1">

- **GitHub:** [github.com/fernandobortotti](https://github.com/fernandobortotti)
- **LinkedIn:** [linkedin.com/in/fbortotti](https://www.linkedin.com/in/fbortotti/)
- **E-mail:** [fernando.bortotti@bsd.com.br](mailto:fernando.bortotti@bsd.com.br)

</div>

> **Aviso:** todo o conteúdo deste blog tem finalidade exclusivamente educacional. Não me responsabilizo pelo uso indevido das informações aqui apresentadas. Aplique esse conhecimento de forma ética e dentro da lei.

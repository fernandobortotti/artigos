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

{% assign n_pg = site.data.cves | where: "grupo", "pgAdmin 4" | size %}{% assign n_wp = site.data.cves | where: "grupo", "WordPress" | size %}
Até agora, {{ site.data.cves | size }} vulnerabilidades que reportei de forma responsável receberam identificadores CVE oficiais: {{ n_pg }} no **pgAdmin 4** e {{ n_wp }} em plugins **WordPress**.

{% include severidade-resumo.html %}

A lista completa, com nota CVSS, resumo e análise de cada uma, está em [~/cves]({{ '/cves/' | relative_url }}). O registro oficial fica na [busca do cve.org](https://www.cve.org/CVERecord/SearchResults?query=bortotti).

## Contato

<div class="callout" markdown="1">

- **GitHub:** [github.com/fernandobortotti](https://github.com/fernandobortotti)
- **LinkedIn:** [linkedin.com/in/fbortotti](https://www.linkedin.com/in/fbortotti/)
- **E-mail:** [fernando.bortotti@bsd.com.br](mailto:fernando.bortotti@bsd.com.br)

</div>

> **Aviso:** todo o conteúdo deste blog tem finalidade exclusivamente educacional. Não me responsabilizo pelo uso indevido das informações aqui apresentadas. Aplique esse conhecimento de forma ética e dentro da lei.

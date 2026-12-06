/*
 * filtro.js: filtro por categoria nas listas do site (artigos na home, CVEs em /cves/).
 *
 * A barra <div class="filtro" data-alvo="ID"> controla os itens [data-tags] da
 * lista com aquele id; o primeiro botão é o "todos". Sem JavaScript a barra fica
 * escondida e a lista aparece inteira. O filtro escolhido vai para o endereço
 * (?f=categoria), então dá para compartilhar o link já filtrado.
 */
(function () {
  "use strict";

  function cada(lista, fn) {
    Array.prototype.forEach.call(lista, fn);
  }

  function preparar(barra) {
    var lista = document.getElementById(barra.getAttribute("data-alvo"));
    var botoes = barra.querySelectorAll("button[data-filtro]");
    if (!lista || !botoes.length) return;

    var itens = lista.querySelectorAll("[data-tags]");
    var status = barra.querySelector(".filtro-status");
    var todos = botoes[0].getAttribute("data-filtro");

    function aplicar(valor, gravar) {
      var existe = false;
      cada(botoes, function (b) {
        if (b.getAttribute("data-filtro") === valor) existe = true;
      });
      if (!existe) valor = todos;

      cada(botoes, function (b) {
        b.setAttribute("aria-pressed", b.getAttribute("data-filtro") === valor ? "true" : "false");
      });

      var visiveis = 0;
      cada(itens, function (el) {
        var tags = (el.getAttribute("data-tags") || "").split(/\s+/);
        var mostra = valor === todos || tags.indexOf(valor) !== -1;
        el.hidden = !mostra;
        if (mostra) visiveis += 1;
      });

      if (status) {
        status.textContent = valor === todos ? "" : "mostrando " + visiveis + " de " + itens.length;
      }

      if (gravar && window.URL && window.history && history.replaceState) {
        var url = new URL(window.location.href);
        if (valor === todos) url.searchParams.delete("f");
        else url.searchParams.set("f", valor);
        history.replaceState(null, "", url.toString());
      }
    }

    barra.addEventListener("click", function (e) {
      var botao = e.target.closest ? e.target.closest("button[data-filtro]") : null;
      if (botao && barra.contains(botao)) aplicar(botao.getAttribute("data-filtro"), true);
    });

    barra.hidden = false;

    var inicial = window.URLSearchParams ? new URLSearchParams(window.location.search).get("f") : null;
    if (inicial) aplicar(inicial, false);
  }

  function iniciar() {
    cada(document.querySelectorAll(".filtro[data-alvo]"), preparar);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", iniciar);
  } else {
    iniciar();
  }
})();

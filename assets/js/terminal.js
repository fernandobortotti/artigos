/*
 * terminal.js: efeito de terminal nos blocos <div class="hero digitando">.
 *
 * Digita o comando do prompt (o "whoami") letra por letra. Quando ele termina,
 * "aperta Enter" e digita a saída, também letra por letra, mantendo negrito,
 * itálico e links. No fim, abre um novo prompt com o cursor piscando.
 *
 * Sem JavaScript, ou para quem pede menos movimento no sistema
 * (prefers-reduced-motion), o texto aparece completo, sem animação.
 * Um clique no bloco, ou a tecla Esc, pula a animação.
 */
(function () {
  "use strict";

  var INICIO = 350;      // ms até começar a digitar o comando
  var TECLA_MIN = 70;    // ms por tecla no comando (varia entre MIN e MAX)
  var TECLA_MAX = 160;
  var ENTER = 450;       // pausa entre o fim do comando e o início da saída
  var SAIDA = 12;        // ms por caractere da saída

  function menosMovimento() {
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function nosDeTexto(raiz) {
    var lista = [];
    var walker = document.createTreeWalker(raiz, NodeFilter.SHOW_TEXT, null);
    while (walker.nextNode()) lista.push(walker.currentNode);
    return lista;
  }

  function animar(bloco) {
    var prompt = bloco.querySelector(".prompt");
    if (!prompt) {
      bloco.classList.add("term-pronto");
      return;
    }

    var saidas = [];
    for (var el = prompt.nextElementSibling; el; el = el.nextElementSibling) saidas.push(el);

    // Reserva a altura final: o resto da página não "pula" enquanto o texto aparece.
    bloco.style.minHeight = bloco.offsetHeight + "px";

    var comando = prompt.textContent;
    var trechos = [];
    saidas.forEach(function (el) {
      nosDeTexto(el).forEach(function (no) {
        trechos.push({ no: no, texto: no.nodeValue, el: el });
        no.nodeValue = "";
      });
      el.classList.add("term-oculto");
    });

    var cursor = document.createElement("span");
    cursor.className = "term-cursor";
    cursor.setAttribute("aria-hidden", "true");
    prompt.textContent = "";
    prompt.appendChild(cursor);

    bloco.classList.add("term-digitando", "term-pronto");
    bloco.setAttribute("aria-busy", "true");

    var timer = null;
    var acabou = false;
    var i = 0;   // posição no comando
    var t = 0;   // trecho de texto atual da saída
    var c = 0;   // caracteres já mostrados do trecho atual

    function fim() {
      if (acabou) return;
      acabou = true;
      clearTimeout(timer);
      prompt.textContent = comando;
      trechos.forEach(function (x) { x.no.nodeValue = x.texto; });
      saidas.forEach(function (el) { el.classList.remove("term-oculto"); });
      bloco.classList.remove("term-digitando");
      bloco.removeAttribute("aria-busy");
      bloco.style.minHeight = "";
      var novo = document.createElement("p");
      novo.className = "prompt term-novo";
      novo.appendChild(cursor);
      bloco.appendChild(novo);
      bloco.removeEventListener("click", fim);
      document.removeEventListener("keydown", esc);
    }

    function esc(e) {
      if (e.key === "Escape") fim();
    }

    function digitaComando() {
      if (i < comando.length) {
        prompt.insertBefore(document.createTextNode(comando.charAt(i)), cursor);
        i += 1;
        timer = setTimeout(digitaComando, TECLA_MIN + Math.random() * (TECLA_MAX - TECLA_MIN));
      } else {
        timer = setTimeout(digitaSaida, ENTER);
      }
    }

    function digitaSaida() {
      while (t < trechos.length && c >= trechos[t].texto.length) {
        t += 1;
        c = 0;
      }
      if (t >= trechos.length) {
        fim();
        return;
      }
      var atual = trechos[t];
      atual.el.classList.remove("term-oculto");
      c += 1;
      atual.no.nodeValue = atual.texto.slice(0, c);
      atual.no.parentNode.insertBefore(cursor, atual.no.nextSibling);
      timer = setTimeout(digitaSaida, SAIDA);
    }

    bloco.addEventListener("click", fim);
    document.addEventListener("keydown", esc);
    timer = setTimeout(digitaComando, INICIO);
  }

  function iniciar() {
    var blocos = document.querySelectorAll(".hero.digitando");
    Array.prototype.forEach.call(blocos, function (bloco) {
      if (menosMovimento()) {
        bloco.classList.add("term-pronto");
      } else {
        animar(bloco);
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", iniciar);
  } else {
    iniciar();
  }
})();

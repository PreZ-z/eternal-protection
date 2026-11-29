/* Eternal Protection — landing interactions */
(function () {
  "use strict";

  var nav = document.getElementById("nav");
  if (nav) {
    function onScroll() {
      if (window.scrollY > 24) nav.classList.add("scrolled");
      else nav.classList.remove("scrolled");
    }
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  var y = document.getElementById("year");
  if (y) y.textContent = new Date().getFullYear();

  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (e) {
      if (e.isIntersecting) {
        e.target.classList.add("in");
        io.unobserve(e.target);
      }
    });
  }, { threshold: 0.12, rootMargin: "0px 0px -8% 0px" });
  document.querySelectorAll(".reveal").forEach(function (el, i) {
    el.style.transitionDelay = (Math.min(i % 6, 5) * 0.06) + "s";
    io.observe(el);
  });

  var heroCode = document.getElementById("hero-code");
  if (heroCode) {
    var lines = [
      { h: '<span class="c">-- sealed by Eternal · standard tier</span>' },
      { h: '<span class="k">local</span> E=<span class="n">0x5F</span>,<span class="n">0x1A</span>,<span class="n">0xC4</span>,<span class="n">0x9E</span>,<span class="n">0x02</span>' },
      { h: '<span class="k">local</span> V=<span class="cur">eternal</span>(<span class="s">"\\x1f\\x8b\\x3c\\xa7"</span>)' },
      { h: '<span class="k">return</span> V:<span class="cur">run</span>{ seed=<span class="n">0x9A4F</span> }' },
      { h: '<span class="c">-- 0 readable symbols remain</span>' },
      { h: '<span class="k">for</span> i=<span class="n">1</span>,#K <span class="k">do</span> K[i]=E(K[i]) <span class="k">end</span>' },
      { h: '<span class="cur">E.verify</span>() <span class="k">or</span> <span class="k">return</span> <span class="n">nil</span>' }
    ];
    var li = 0;
    function typeLine() {
      if (li >= lines.length) { li = 0; heroCode.innerHTML = ""; }
      heroCode.innerHTML += lines[li].h + "\n";
      li++;
      setTimeout(typeLine, li === 1 ? 520 : 620);
    }
    typeLine();
  }
})();

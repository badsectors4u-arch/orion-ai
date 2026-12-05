// Orion Marketing Website — 3D Interactive Motion, Canvas Orbital Field & Validation
(function () {
  "use strict";

  var prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ---------- Mobile Navigation (Full-height panel + staggered links) ---------- */
  var toggle = document.getElementById("nav-toggle");
  var mobileMenu = document.getElementById("mobile-menu");

  function setMenuState(open) {
    if (!toggle || !mobileMenu) return;
    toggle.setAttribute("aria-expanded", open ? "true" : "false");
    mobileMenu.classList.toggle("open", open);
    mobileMenu.setAttribute("aria-hidden", open ? "false" : "true");
    document.body.style.overflow = open ? "hidden" : "";
  }

  if (toggle && mobileMenu) {
    toggle.addEventListener("click", function () {
      setMenuState(!mobileMenu.classList.contains("open"));
    });
    mobileMenu.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () { setMenuState(false); });
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && mobileMenu.classList.contains("open")) {
        setMenuState(false);
        toggle.focus();
      }
    });
  }

  /* ---------- Active Navigation Link ---------- */
  var currentPath = window.location.pathname.replace(/\/index\.html$/, "/").replace(/\.html$/, "");
  document.querySelectorAll(".nav-links a[href], .mobile-menu-list a[href]").forEach(function (a) {
    var linkPath = a.pathname.replace(/\/index\.html$/, "/").replace(/\.html$/, "");
    if (linkPath === currentPath || (linkPath !== "/" && currentPath.indexOf(linkPath) === 0)) {
      a.classList.add("active");
      a.setAttribute("aria-current", "page");
    }
  });

  /* ---------- Footer Year ---------- */
  document.querySelectorAll("[data-year]").forEach(function (el) {
    el.textContent = String(new Date().getFullYear());
  });

  /* ---------- Interactive 3D Perspective Tilt Cards ---------- */
  if (!prefersReduced) {
    document.querySelectorAll("[data-tilt]").forEach(function (card) {
      card.addEventListener("pointermove", function (e) {
        if (window.innerWidth < 768) return;
        var rect = card.getBoundingClientRect();
        var x = e.clientX - rect.left;
        var y = e.clientY - rect.top;
        card.style.setProperty("--mx", x + "px");
        card.style.setProperty("--my", y + "px");
        var rx = ((0.5 - y / rect.height) * 5).toFixed(2);
        var ry = ((x / rect.width - 0.5) * 6).toFixed(2);
        card.style.transform = "perspective(1000px) rotateX(" + rx + "deg) rotateY(" + ry + "deg) translateY(-2px)";
      });

      card.addEventListener("pointerleave", function () {
        card.style.transform = "perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0)";
      });
    });
  }

  /* ---------- Interactive Pipeline Phase Switcher ---------- */
  var phasePills = document.querySelectorAll("[data-phase-btn]");
  var phasePanels = document.querySelectorAll("[data-phase-output]");
  if (phasePills.length && phasePanels.length) {
    phasePills.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var target = btn.getAttribute("data-phase-btn");
        phasePills.forEach(function (p) {
          p.classList.remove("active");
          p.setAttribute("aria-selected", "false");
        });
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        phasePanels.forEach(function (panel) {
          panel.style.display = panel.getAttribute("data-phase-output") === target ? "block" : "none";
        });
      });
    });
  }

  /* ---------- IntersectionObserver Scroll Reveals ---------- */
  var revealEls = document.querySelectorAll("[data-reveal]");
  if (revealEls.length) {
    if (prefersReduced || !("IntersectionObserver" in window)) {
      revealEls.forEach(function (el) { el.classList.add("is-visible"); });
    } else {
      var revealObs = new IntersectionObserver(function (entries, observer) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      }, { threshold: 0.1, rootMargin: "0px 0px -32px 0px" });
      revealEls.forEach(function (el) { revealObs.observe(el); });
    }
  }

  /* ---------- Mandatory Tagline Reveal (Word-by-word scroll illumination) ---------- */
  var taglineSection = document.querySelector("[data-tagline-reveal]");
  if (taglineSection) {
    var words = taglineSection.textContent.trim().split(/\s+/);
    taglineSection.innerHTML = "";
    var spans = words.map(function (word, idx) {
      var span = document.createElement("span");
      span.className = "reveal-word" + (prefersReduced ? " is-lit" : "");
      span.textContent = word + (idx < words.length - 1 ? " " : "");
      taglineSection.appendChild(span);
      return span;
    });

    if (!prefersReduced) {
      var ticking = false;
      var activeTagline = false;
      var updateWords = function () {
        ticking = false;
        var rect = taglineSection.getBoundingClientRect();
        var vh = window.innerHeight || document.documentElement.clientHeight;
        var start = vh * 0.85;
        var end = vh * 0.3;
        var progress = (start - rect.top) / (start - end + rect.height * 0.5);
        progress = Math.max(0, Math.min(1, progress));
        var litCount = Math.floor(progress * spans.length);
        spans.forEach(function (s, idx) {
          if (idx <= litCount && progress > 0.02) s.classList.add("is-lit");
          else s.classList.remove("is-lit");
        });
      };
      var scheduleUpdate = function () {
        if (!activeTagline || ticking) return;
        ticking = true;
        window.requestAnimationFrame(updateWords);
      };
      if ("IntersectionObserver" in window) {
        new IntersectionObserver(function (entries) {
          activeTagline = entries[0].isIntersecting;
          if (activeTagline) scheduleUpdate();
        }, { rootMargin: "100px 0px 100px 0px" }).observe(taglineSection);
      } else {
        activeTagline = true;
      }
      window.addEventListener("scroll", scheduleUpdate, { passive: true });
      updateWords();
    }
  }

  /* ---------- FAQ Live Search Filter ---------- */
  var faqSearch = document.getElementById("faq-search");
  var faqCards = document.querySelectorAll("[data-faq-item]");
  var faqEmpty = document.getElementById("faq-empty");
  if (faqSearch && faqCards.length) {
    faqSearch.addEventListener("input", function () {
      var q = faqSearch.value.trim().toLowerCase();
      var visibleCount = 0;
      faqCards.forEach(function (card) {
        var match = !q || card.textContent.toLowerCase().indexOf(q) !== -1;
        card.style.display = match ? "" : "none";
        if (match) visibleCount++;
      });
      if (faqEmpty) faqEmpty.style.display = visibleCount === 0 ? "block" : "none";
    });
  }

  /* ---------- Interactive Product Workspace Explorer Tabs ---------- */
  var wsTabs = document.querySelectorAll("[data-ws-tab]");
  var wsPanels = document.querySelectorAll("[data-ws-panel]");
  if (wsTabs.length && wsPanels.length) {
    wsTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        var target = tab.getAttribute("data-ws-tab");
        wsTabs.forEach(function (t) {
          t.classList.remove("active");
          t.setAttribute("aria-selected", "false");
        });
        tab.classList.add("active");
        tab.setAttribute("aria-selected", "true");
        wsPanels.forEach(function (p) {
          p.style.display = p.getAttribute("data-ws-panel") === target ? "block" : "none";
        });
      });
    });
  }

  /* ---------- Interactive 19-Engine Matrix Category Filter ---------- */
  var engFilters = document.querySelectorAll("[data-engine-filter]");
  var engCards = document.querySelectorAll("[data-engine-cat]");
  if (engFilters.length && engCards.length) {
    engFilters.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var cat = btn.getAttribute("data-engine-filter");
        engFilters.forEach(function (b) {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        });
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        engCards.forEach(function (card) {
          var match = cat === "all" || card.getAttribute("data-engine-cat") === cat;
          card.style.display = match ? "flex" : "none";
        });
      });
    });
  }

  /* ---------- Deployment Tabs ---------- */
  var tabBtns = document.querySelectorAll("[data-tab-target]");
  var tabPanels = document.querySelectorAll("[data-tab-panel]");
  if (tabBtns.length && tabPanels.length) {
    tabBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var target = btn.getAttribute("data-tab-target");
        tabBtns.forEach(function (b) {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        });
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        tabPanels.forEach(function (panel) {
          panel.style.display = panel.getAttribute("data-tab-panel") === target ? "" : "none";
        });
      });
    });
  }

  /* ---------- Docs TOC Highlight via IntersectionObserver ---------- */
  var tocLinks = document.querySelectorAll(".docs-toc a[href^='#']");
  if (tocLinks.length && "IntersectionObserver" in window) {
    var linkById = {};
    tocLinks.forEach(function (a) { linkById[a.getAttribute("href").slice(1)] = a; });
    var docObs = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          tocLinks.forEach(function (a) { a.classList.remove("active"); });
          var activeLink = linkById[entry.target.id];
          if (activeLink) activeLink.classList.add("active");
        }
      });
    }, { rootMargin: "-90px 0px -65% 0px", threshold: 0 });
    Object.keys(linkById).forEach(function (id) {
      var heading = document.getElementById(id);
      if (heading) docObs.observe(heading);
    });
  }

  /* ---------- Contact Form Validation ---------- */
  var contactForm = document.getElementById("contact-form");
  if (contactForm) {
    contactForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var nameInput = document.getElementById("contact-name");
      var emailInput = document.getElementById("contact-email");
      var msgInput = document.getElementById("contact-message");
      var statusBox = document.getElementById("contact-status");
      var valid = true;
      var emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

      function setFieldError(input, errId, isInvalid) {
        var errEl = document.getElementById(errId);
        if (input) input.classList.toggle("is-error", isInvalid);
        if (errEl) errEl.classList.toggle("visible", isInvalid);
        if (isInvalid) valid = false;
      }

      setFieldError(nameInput, "err-name", !nameInput || nameInput.value.trim().length < 2);
      setFieldError(emailInput, "err-email", !emailInput || !emailRegex.test(emailInput.value.trim()));
      setFieldError(msgInput, "err-message", !msgInput || msgInput.value.trim().length < 10);

      if (!valid) {
        if (statusBox) {
          statusBox.textContent = "Please fix the highlighted fields before sending your inquiry.";
          statusBox.classList.add("visible");
        }
        return;
      }

      var subject = encodeURIComponent("Orion Security Inquiry from " + nameInput.value.trim());
      var body = encodeURIComponent(msgInput.value.trim() + "\n\nReply to: " + emailInput.value.trim());
      if (statusBox) {
        statusBox.textContent = "Your message is ready. Opening your email client to send to hello@orion.ai.";
        statusBox.classList.add("visible");
      }
      window.location.href = "mailto:hello@orion.ai?subject=" + subject + "&body=" + body;
    });
  }
})();

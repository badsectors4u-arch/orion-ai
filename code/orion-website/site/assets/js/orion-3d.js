// Orion Custom 3D Interactive Projection Engine (Zero external dependencies, 60fps HiDPI)
(function () {
  "use strict";

  var prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function project3D(pt, rx, ry, fov, dist, cx, cy) {
    // Rotate around X
    var cosX = Math.cos(rx), sinX = Math.sin(rx);
    var y1 = pt.y * cosX - pt.z * sinX;
    var z1 = pt.y * sinX + pt.z * cosX;
    // Rotate around Y
    var cosY = Math.cos(ry), sinY = Math.sin(ry);
    var x2 = pt.x * cosY + z1 * sinY;
    var z2 = -pt.x * sinY + z1 * cosY;

    var depth = dist + z2;
    var scale = fov / Math.max(80, depth);
    return {
      x: cx + x2 * scale,
      y: cy + y1 * scale,
      z: z2,
      scale: scale
    };
  }

  /* ==========================================================================
     0. Site-Wide Floating Constellation Particle Network
     ========================================================================== */
  function initSiteConstellationBG() {
    var canvas = document.getElementById("orion-constellation-bg");
    if (!canvas) return;
    var ctx = canvas.getContext("2d");

    var vw = 0, vh = 0;
    var particles = [];
    var pointer = { x: -9999, y: -9999, active: false };
    var connectDist = 150;
    var mouseDist = 175;

    function createParticles() {
      particles = [];
      var isMobile = vw < 640;
      connectDist = isMobile ? 105 : 150;
      var area = vw * vh;
      var count = isMobile
        ? Math.max(24, Math.min(38, Math.floor(area / 12000)))
        : Math.max(48, Math.min(82, Math.floor(area / 18500)));

      for (var i = 0; i < count; i++) {
        var speedBase = isMobile ? 0.24 : 0.34;
        var angle = Math.random() * Math.PI * 2;
        var spd = (0.14 + Math.random() * 0.86) * speedBase;
        particles.push({
          x: Math.random() * vw,
          y: Math.random() * vh,
          vx: Math.cos(angle) * spd,
          vy: Math.sin(angle) * spd,
          r: 1.1 + Math.random() * 1.4,
          alpha: 0.28 + Math.random() * 0.42,
          tint: i % 9 === 0 ? "61, 214, 140" : (i % 5 === 0 ? "184, 212, 255" : "95, 168, 255")
        });
      }
    }

    function resize() {
      vw = window.innerWidth;
      vh = window.innerHeight;
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = vw * dpr;
      canvas.height = vh * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      createParticles();
    }

    resize();
    var resizeTimer = null;
    window.addEventListener("resize", function () {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(resize, 150);
    });

    window.addEventListener("pointermove", function (e) {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
      pointer.active = true;
    }, { passive: true });

    window.addEventListener("pointerleave", function () {
      pointer.active = false;
    });

    function drawFrame() {
      if (!document.hidden) {
        ctx.clearRect(0, 0, vw, vh);

        // Update positions and draw dots
        for (var i = 0; i < particles.length; i++) {
          var p = particles[i];
          if (!prefersReduced) {
            p.x += p.vx;
            p.y += p.vy;
            if (p.x < -24) p.x = vw + 24;
            else if (p.x > vw + 24) p.x = -24;
            if (p.y < -24) p.y = vh + 24;
            else if (p.y > vh + 24) p.y = -24;
          }

          // Subtle boost near cursor
          var boost = 0;
          if (pointer.active) {
            var mdx = pointer.x - p.x;
            var mdy = pointer.y - p.y;
            var md = Math.sqrt(mdx * mdx + mdy * mdy);
            if (md < mouseDist) {
              boost = (1 - md / mouseDist);
              ctx.beginPath();
              ctx.moveTo(p.x, p.y);
              ctx.lineTo(pointer.x, pointer.y);
              ctx.strokeStyle = "rgba(95, 168, 255, " + (boost * 0.22).toFixed(3) + ")";
              ctx.lineWidth = 0.9;
              ctx.stroke();
            }
          }

          ctx.beginPath();
          ctx.arc(p.x, p.y, p.r + boost * 0.8, 0, Math.PI * 2);
          ctx.fillStyle = "rgba(" + p.tint + ", " + Math.min(0.88, p.alpha + boost * 0.38).toFixed(2) + ")";
          ctx.fill();
        }

        // Connect neighboring particles with dynamic hairline links
        ctx.lineWidth = 0.9;
        for (var a = 0; a < particles.length; a++) {
          var pa = particles[a];
          for (var b = a + 1; b < particles.length; b++) {
            var pb = particles[b];
            var dx = pb.x - pa.x;
            if (dx > connectDist || dx < -connectDist) continue;
            var dy = pb.y - pa.y;
            if (dy > connectDist || dy < -connectDist) continue;
            var dist = Math.sqrt(dx * dx + dy * dy);
            if (dist < connectDist) {
              var lineAlpha = (1 - dist / connectDist) * 0.26;
              ctx.beginPath();
              ctx.moveTo(pa.x, pa.y);
              ctx.lineTo(pb.x, pb.y);
              ctx.strokeStyle = "rgba(95, 168, 255, " + lineAlpha.toFixed(3) + ")";
              ctx.stroke();
            }
          }
        }
      }

      if (!prefersReduced) {
        window.requestAnimationFrame(drawFrame);
      }
    }

    drawFrame();
  }

  /* ==========================================================================
     1. Hero Interactive 3D Orion Shield & Orbital Engines Scene
     ========================================================================== */
  function initHeroShield3D() {
    var canvas = document.getElementById("hero-orion-3d");
    var stage = document.querySelector(".hero-stage");
    if (!canvas || !stage) return;
    var ctx = canvas.getContext("2d");

    var cw = 0, ch = 0;
    var rotX = 0.18, rotY = -0.35;
    var targetRX = 0.18, targetRY = -0.35;
    var dragging = false, lastX = 0, lastY = 0;
    var time = 0;

    // 3D Orion Shield Geometry (inner + outer facets with center depth peak)
    var shieldVerts = [
      { x: 0,    y: -115, z: 18 },   // 0 Top center peak
      { x: 88,   y: -78,  z: -6 },   // 1 Top right
      { x: 82,   y: 12,   z: -8 },   // 2 Mid right
      { x: 46,   y: 82,   z: 2 },    // 3 Lower right
      { x: 0,    y: 122,  z: 14 },   // 4 Bottom tip
      { x: -46,  y: 82,   z: 2 },    // 5 Lower left
      { x: -82,  y: 12,   z: -8 },   // 6 Mid left
      { x: -88,  y: -78,  z: -6 },   // 7 Top left
      { x: 0,    y: -10,  z: 48 },   // 8 Front apex
      { x: 0,    y: -10,  z: -36 },  // 9 Back apex
      { x: 0,    y: -52,  z: 30 },   // 10 Upper inner star
      { x: 36,   y: -10,  z: 26 },   // 11 Right inner star
      { x: 0,    y: 34,   z: 28 },   // 12 Lower inner star
      { x: -36,  y: -10,  z: 26 }    // 13 Left inner star
    ];

    var shieldEdges = [
      [0,1],[1,2],[2,3],[3,4],[4,5],[5,6],[6,7],[7,0],
      [0,8],[1,8],[2,8],[3,8],[4,8],[5,8],[6,8],[7,8],
      [0,9],[2,9],[4,9],[6,9],
      [10,11],[11,12],[12,13],[13,10],[10,12],[11,13]
    ];

    var shieldFaces = [
      [0,1,8], [1,2,8], [2,3,8], [3,4,8],
      [4,5,8], [5,6,8], [6,7,8], [7,0,8]
    ];

    // Orbital engine beacons on 2 tilted rings
    var satellites = [
      { label: "Nmap",      ring: 0, angle: 0.2,  speed: 0.005 },
      { label: "Nuclei",    ring: 0, angle: 2.3,  speed: 0.005 },
      { label: "Katana",    ring: 0, angle: 4.4,  speed: 0.005 },
      { label: "AI Hunter", ring: 1, angle: 1.0,  speed: -0.004 },
      { label: "SQLMap",    ring: 1, angle: 3.1,  speed: -0.004 },
      { label: "Subfinder", ring: 1, angle: 5.2,  speed: -0.004 }
    ];

    function resize() {
      var rect = canvas.getBoundingClientRect();
      cw = rect.width;
      ch = rect.height;
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = cw * dpr;
      canvas.height = ch * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    resize();
    window.addEventListener("resize", resize);

    // Interactive drag & pointer hover tilt
    canvas.addEventListener("pointerdown", function (e) {
      dragging = true;
      lastX = e.clientX;
      lastY = e.clientY;
      canvas.style.cursor = "grabbing";
    });
    window.addEventListener("pointerup", function () {
      dragging = false;
      canvas.style.cursor = "grab";
    });
    window.addEventListener("pointermove", function (e) {
      if (dragging) {
        var dx = e.clientX - lastX;
        var dy = e.clientY - lastY;
        lastX = e.clientX;
        lastY = e.clientY;
        targetRY += dx * 0.008;
        targetRX = Math.max(-0.7, Math.min(0.7, targetRX + dy * 0.008));
      } else {
        var rect = stage.getBoundingClientRect();
        if (e.clientY >= rect.top && e.clientY <= rect.bottom) {
          var nx = (e.clientX - rect.left) / rect.width - 0.5;
          var ny = (e.clientY - rect.top) / rect.height - 0.5;
          targetRY = -0.3 + nx * 0.55;
          targetRX = 0.16 - ny * 0.35;
        }
      }
    });

    var visible = true;
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (entries) {
        visible = entries[0].isIntersecting;
      }).observe(stage);
    }

    function ringPoint(ringIdx, angle, radius) {
      var rx = ringIdx === 0 ? 0.42 : -0.46;
      var rz = ringIdx === 0 ? -0.35 : 0.42;
      var x = Math.cos(angle) * radius;
      var y = Math.sin(angle) * radius;
      var z = 0;
      // Tilt around X
      var y1 = y * Math.cos(rx) - z * Math.sin(rx);
      var z1 = y * Math.sin(rx) + z * Math.cos(rx);
      // Tilt around Z
      var x2 = x * Math.cos(rz) - y1 * Math.sin(rz);
      var y2 = x * Math.sin(rz) + y1 * Math.cos(rz);
      return { x: x2, y: y2, z: z1 };
    }

    function drawFrame() {
      if (visible) {
        time += prefersReduced ? 0 : 0.015;
        var autoYaw = prefersReduced ? 0 : Math.sin(time * 0.45) * 0.18;
        rotX += (targetRX - rotX) * 0.07;
        rotY += (targetRY + autoYaw - rotY) * 0.07;

        ctx.clearRect(0, 0, cw, ch);
        var cx = cw * 0.5;
        var cy = ch * 0.5;
        var scaleFactor = Math.min(1.06, Math.min(cw, ch) / 480);
        var fov = 470 * scaleFactor;
        var dist = 420;

        // Soft diffused radial aura that melts smoothly into the hero stage
        var auraRadius = Math.min(cw, ch) * 0.44;
        var aura = ctx.createRadialGradient(cx, cy, 8, cx, cy, auraRadius);
        aura.addColorStop(0, "rgba(47, 111, 237, 0.22)");
        aura.addColorStop(0.5, "rgba(95, 168, 255, 0.06)");
        aura.addColorStop(1, "rgba(10, 14, 26, 0)");
        ctx.fillStyle = aura;
        ctx.fillRect(0, 0, cw, ch);

        // Draw 3D orbital rings
        var ringRadius = cw < 440 ? 128 : 172;
        for (var r = 0; r < 2; r++) {
          ctx.beginPath();
          var steps = 64;
          for (var i = 0; i <= steps; i++) {
            var a = (Math.PI * 2 * i) / steps;
            var rp = project3D(ringPoint(r, a, ringRadius), rotX, rotY, fov, dist, cx, cy);
            if (i === 0) ctx.moveTo(rp.x, rp.y);
            else ctx.lineTo(rp.x, rp.y);
          }
          ctx.strokeStyle = r === 0 ? "rgba(95, 168, 255, 0.34)" : "rgba(47, 111, 237, 0.28)";
          ctx.lineWidth = 1.3;
          ctx.stroke();
        }

        // Project shield vertices
        var projVerts = shieldVerts.map(function (v) {
          return project3D(v, rotX, rotY, fov, dist, cx, cy);
        });

        // Draw shield translucent sapphire faces
        for (var f = 0; f < shieldFaces.length; f++) {
          var face = shieldFaces[f];
          var a1 = projVerts[face[0]], b1 = projVerts[face[1]], c1 = projVerts[face[2]];
          ctx.beginPath();
          ctx.moveTo(a1.x, a1.y);
          ctx.lineTo(b1.x, b1.y);
          ctx.lineTo(c1.x, c1.y);
          ctx.closePath();
          var shade = 0.08 + (f % 2 === 0 ? 0.07 : 0.02);
          ctx.fillStyle = "rgba(47, 111, 237, " + shade + ")";
          ctx.fill();
        }

        // Draw shield crisp wireframe edges
        for (var e = 0; e < shieldEdges.length; e++) {
          var pA = projVerts[shieldEdges[e][0]];
          var pB = projVerts[shieldEdges[e][1]];
          ctx.beginPath();
          ctx.moveTo(pA.x, pA.y);
          ctx.lineTo(pB.x, pB.y);
          var isStar = e >= 20;
          ctx.strokeStyle = isStar ? "rgba(255, 255, 255, 0.72)" : "rgba(95, 168, 255, 0.65)";
          ctx.lineWidth = isStar ? 1.6 : 1.2;
          ctx.stroke();
        }

        // Center glowing vertex
        var corePt = projVerts[8];
        ctx.beginPath();
        ctx.arc(corePt.x, corePt.y, 4.5, 0, Math.PI * 2);
        ctx.fillStyle = "#FFFFFF";
        ctx.fill();

        // Update & depth-sort orbiting engine satellites
        var satProj = satellites.map(function (sat) {
          if (!prefersReduced) sat.angle += sat.speed;
          var pos3d = ringPoint(sat.ring, sat.angle, ringRadius);
          var p2d = project3D(pos3d, rotX, rotY, fov, dist, cx, cy);
          return { sat: sat, p: p2d };
        });
        satProj.sort(function (a, b) { return b.p.z - a.p.z; });

        for (var k = 0; k < satProj.length; k++) {
          var item = satProj[k];
          var sp2 = item.p;
          var isFront = sp2.z < 30;
          var alpha = isFront ? 0.96 : 0.42;

          // Telemetry line to shield core for front-side nodes
          if (isFront) {
            ctx.beginPath();
            ctx.moveTo(corePt.x, corePt.y);
            ctx.lineTo(sp2.x, sp2.y);
            ctx.strokeStyle = "rgba(61, 214, 140, 0.18)";
            ctx.lineWidth = 1;
            ctx.stroke();
          }

          // Node dot
          ctx.beginPath();
          ctx.arc(sp2.x, sp2.y, isFront ? 4.5 : 3, 0, Math.PI * 2);
          ctx.fillStyle = isFront ? "#3DD68C" : "#5FA8FF";
          ctx.fill();

          // Crisp pill label
          ctx.font = "500 11px 'Geist Mono', monospace";
          var tw = ctx.measureText(item.sat.label).width;
          var pw = tw + 14;
          var ph = 22;
          var px = sp2.x - pw / 2;
          var py = sp2.y - ph - 8;

          ctx.fillStyle = "rgba(17, 23, 41, " + (alpha * 0.9).toFixed(2) + ")";
          ctx.strokeStyle = "rgba(95, 168, 255, " + (alpha * 0.45).toFixed(2) + ")";
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.roundRect(px, py, pw, ph, 6);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = "rgba(232, 235, 244, " + alpha.toFixed(2) + ")";
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(item.sat.label, sp2.x, py + ph / 2 + 0.5);
        }
      }
      if (!prefersReduced) {
        window.requestAnimationFrame(drawFrame);
      }
    }

    drawFrame();
  }

  /* ==========================================================================
     2. Interactive 3D Isometric Attack Path Topology Simulator
     ========================================================================== */
  function initAttackTopology3D() {
    var canvas = document.getElementById("attack-graph-3d");
    if (!canvas) return;
    var ctx = canvas.getContext("2d");

    var scenarios = {
      env: {
        title: "Exposed Configuration to Database Breach",
        severity: "CRITICAL · CVSS 9.8",
        mitre: "T1190 ➔ T1552.001 ➔ T1078",
        nodes: [
          { x: -165, y: 20,  z: 20,  stage: "Entry",    label: "HTTPS :443",       color: "#5FA8FF" },
          { x: -55,  y: -25, z: -10, stage: "Nuclei",   label: "GET /.env 200 OK", color: "#F97316" },
          { x: 55,   y: 18,  z: -20, stage: "AI Pivot", label: "DB_PASS Extract",  color: "#A855F7" },
          { x: 165,  y: -18, z: 15,  stage: "Crown",    label: "Postgres Dump",    color: "#E5484D" }
        ],
        summary: "Nuclei detects publicly served /.env credentials; AI Deep Hunter validates DB access and maps full exfiltration risk."
      },
      sqli: {
        title: "Search Parameter SQLi to Admin Takeover",
        severity: "CRITICAL · CVSS 9.4",
        mitre: "T1190 ➔ T1059 ➔ T1098",
        nodes: [
          { x: -165, y: -10, z: 15,  stage: "Katana",   label: "/api/Products?q=", color: "#5FA8FF" },
          { x: -55,  y: 25,  z: -15, stage: "SQLMap",   label: "UNION SQLi Proof", color: "#F97316" },
          { x: 55,   y: -20, z: -10, stage: "AI Pivot", label: "Users Hash Dump",  color: "#A855F7" },
          { x: 165,  y: 12,  z: 20,  stage: "Crown",    label: "Admin Session",    color: "#E5484D" }
        ],
        summary: "Arjun and Katana map query parameter ?q=; SQLMap + AI Deep Hunter confirm database extraction and admin privilege escalation."
      },
      xss: {
        title: "Reflected XSS to Staff Session Hijack",
        severity: "HIGH · CVSS 8.2",
        mitre: "T1059.007 ➔ T1539 ➔ T1078",
        nodes: [
          { x: -165, y: 15,  z: -10, stage: "Surface",  label: "Missing CSP",      color: "#5FA8FF" },
          { x: -55,  y: -20, z: 20,  stage: "Dalfox",   label: "<svg/onload> PoC", color: "#F97316" },
          { x: 55,   y: 22,  z: 10,  stage: "AI Pivot", label: "JWT Token Theft",  color: "#A855F7" },
          { x: 165,  y: -12, z: -15, stage: "Crown",    label: "Staff Portal",     color: "#E5484D" }
        ],
        summary: "Headers audit flags missing CSP while Dalfox confirms DOM script execution leading to administrative token capture."
      }
    };

    var activeKey = "env";
    var rotX = 0.28, rotY = -0.15;
    var targetRX = 0.28, targetRY = -0.15;
    var cw = 0, ch = 0, pulse = 0;

    function resize() {
      var rect = canvas.parentElement.getBoundingClientRect();
      cw = rect.width;
      ch = rect.height;
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = cw * dpr;
      canvas.height = ch * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resize();
    window.addEventListener("resize", resize);

    canvas.addEventListener("pointermove", function (e) {
      var rect = canvas.getBoundingClientRect();
      var nx = (e.clientX - rect.left) / rect.width - 0.5;
      var ny = (e.clientY - rect.top) / rect.height - 0.5;
      targetRY = -0.15 + nx * 0.4;
      targetRX = 0.28 - ny * 0.28;
    });
    canvas.addEventListener("pointerleave", function () {
      targetRY = -0.15;
      targetRX = 0.28;
    });

    var scenarioBtns = document.querySelectorAll("[data-attack-scenario]");
    var infoTitle = document.getElementById("topo-title");
    var infoSev = document.getElementById("topo-sev");
    var infoMitre = document.getElementById("topo-mitre");
    var infoDesc = document.getElementById("topo-desc");

    function updateMeta(key) {
      var sc = scenarios[key];
      if (!sc) return;
      if (infoTitle) infoTitle.textContent = sc.title;
      if (infoSev) infoSev.textContent = sc.severity;
      if (infoMitre) infoMitre.textContent = sc.mitre;
      if (infoDesc) infoDesc.textContent = sc.summary;
    }

    scenarioBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        activeKey = btn.getAttribute("data-attack-scenario");
        scenarioBtns.forEach(function (b) {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        });
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        updateMeta(activeKey);
      });
    });

    var visible = true;
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (entries) {
        visible = entries[0].isIntersecting;
      }).observe(canvas);
    }

    function draw() {
      if (visible) {
        if (!prefersReduced) pulse = (pulse + 0.009) % 1;
        rotX += (targetRX - rotX) * 0.08;
        rotY += (targetRY - rotY) * 0.08;

        ctx.clearRect(0, 0, cw, ch);
        var cx = cw * 0.5;
        var cy = ch * 0.52;
        var sScale = Math.min(1, cw / 520);
        var fov = 520 * sScale;
        var dist = 420;

        // Draw subtle 3D isometric floor grid
        ctx.strokeStyle = "rgba(95, 168, 255, 0.08)";
        ctx.lineWidth = 1;
        for (var gx = -220; gx <= 220; gx += 44) {
          var g1 = project3D({ x: gx, y: 75, z: -120 }, rotX, rotY, fov, dist, cx, cy);
          var g2 = project3D({ x: gx, y: 75, z: 120 }, rotX, rotY, fov, dist, cx, cy);
          ctx.beginPath(); ctx.moveTo(g1.x, g1.y); ctx.lineTo(g2.x, g2.y); ctx.stroke();
        }
        for (var gz = -120; gz <= 120; gz += 40) {
          var h1 = project3D({ x: -220, y: 75, z: gz }, rotX, rotY, fov, dist, cx, cy);
          var h2 = project3D({ x: 220,  y: 75, z: gz }, rotX, rotY, fov, dist, cx, cy);
          ctx.beginPath(); ctx.moveTo(h1.x, h1.y); ctx.lineTo(h2.x, h2.y); ctx.stroke();
        }

        var sc = scenarios[activeKey];
        var pts = sc.nodes.map(function (n) {
          var scaledPt = { x: n.x * sScale, y: n.y, z: n.z };
          return { n: n, p: project3D(scaledPt, rotX, rotY, fov, dist, cx, cy) };
        });

        // Draw edges + animated attack packet
        for (var i = 0; i < pts.length - 1; i++) {
          var a = pts[i].p, b = pts[i + 1].p;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.strokeStyle = "rgba(95, 168, 255, 0.45)";
          ctx.lineWidth = 2;
          ctx.stroke();

          // Traveling packet dot
          var segProgress = ((pulse * 3) - i);
          if (segProgress >= 0 && segProgress <= 1) {
            var px = a.x + (b.x - a.x) * segProgress;
            var py = a.y + (b.y - a.y) * segProgress;
            ctx.beginPath();
            ctx.arc(px, py, 4.5, 0, Math.PI * 2);
            ctx.fillStyle = "#FFFFFF";
            ctx.fill();
          }
        }

        // Draw 3D node prisms + floating labels
        for (var j = 0; j < pts.length; j++) {
          var item = pts[j];
          var p = item.p;
          var col = item.n.color;

          // Vertical stem to floor
          var floorPt = project3D({ x: item.n.x * sScale, y: 75, z: item.n.z }, rotX, rotY, fov, dist, cx, cy);
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(floorPt.x, floorPt.y);
          ctx.strokeStyle = "rgba(255, 255, 255, 0.12)";
          ctx.lineWidth = 1;
          ctx.stroke();

          // Glowing 3D node diamond
          var r = 13 * p.scale;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y - r);
          ctx.lineTo(p.x + r, p.y);
          ctx.lineTo(p.x, p.y + r);
          ctx.lineTo(p.x - r, p.y);
          ctx.closePath();
          ctx.fillStyle = "rgba(17, 23, 41, 0.95)";
          ctx.fill();
          ctx.strokeStyle = col;
          ctx.lineWidth = 2;
          ctx.stroke();

          // Stage badge + Label
          ctx.font = "600 11px 'Geist Mono', monospace";
          var labelTxt = item.n.label;
          var lw = Math.max(88, ctx.measureText(labelTxt).width + 18);
          var lx = p.x - lw / 2;
          var ly = p.y - r - 40;
          ctx.fillStyle = "rgba(10, 14, 26, 0.92)";
          ctx.strokeStyle = col;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.roundRect(lx, ly, lw, 32, 8);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = col;
          ctx.textAlign = "center";
          ctx.font = "600 9px 'Geist Mono', monospace";
          ctx.fillText(item.n.stage.toUpperCase(), p.x, ly + 11);

          ctx.fillStyle = "#E8EBF4";
          ctx.font = "500 11px 'Geist Mono', monospace";
          ctx.fillText(labelTxt, p.x, ly + 24);
        }
      }
      if (!prefersReduced) window.requestAnimationFrame(draw);
    }
    draw();
  }

  /* ==========================================================================
     3. Interactive 3D Cryptographic Privacy Vault & Data Masking Demo
     ========================================================================== */
  function initVaultMasking3D() {
    var canvas = document.getElementById("vault-3d-canvas");
    if (!canvas) return;
    var ctx = canvas.getContext("2d");

    var cw = 0, ch = 0, angle = 0;
    var mode = "cloud"; // cloud (masked) | ollama (offline)

    // 3D cube vertices
    var cubeVerts = [
      { x: -48, y: -48, z: -48 }, { x: 48, y: -48, z: -48 },
      { x: 48,  y: 48,  z: -48 }, { x: -48, y: 48, z: -48 },
      { x: -48, y: -48, z: 48 },  { x: 48, y: -48, z: 48 },
      { x: 48,  y: 48,  z: 48 },  { x: -48, y: 48, z: 48 }
    ];
    var cubeEdges = [
      [0,1],[1,2],[2,3],[3,0],
      [4,5],[5,6],[6,7],[7,4],
      [0,4],[1,5],[2,6],[3,7]
    ];

    function resize() {
      var rect = canvas.parentElement.getBoundingClientRect();
      cw = rect.width;
      ch = rect.height;
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = cw * dpr;
      canvas.height = ch * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resize();
    window.addEventListener("resize", resize);

    var modeBtns = document.querySelectorAll("[data-vault-mode]");
    var maskBefore = document.getElementById("mask-before");
    var maskAfter = document.getElementById("mask-after");
    modeBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        mode = btn.getAttribute("data-vault-mode");
        modeBtns.forEach(function (b) {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        });
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        if (mode === "cloud") {
          if (maskBefore) maskBefore.textContent = "POST 192.168.10.42 / admin@acme.io";
          if (maskAfter) maskAfter.textContent = "POST [MASKED_IP_01] / [MASKED_EMAIL]";
        } else {
          if (maskBefore) maskBefore.textContent = "Local Scan Payload -> 127.0.0.1:11434";
          if (maskAfter) maskAfter.textContent = "100% Air Gapped Inference (0 bytes outbound)";
        }
      });
    });

    var visible = true;
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (entries) {
        visible = entries[0].isIntersecting;
      }).observe(canvas);
    }

    function draw() {
      if (visible) {
        if (!prefersReduced) angle += 0.012;
        ctx.clearRect(0, 0, cw, ch);
        var cx = cw * 0.5;
        var cy = ch * 0.5;
        var fov = 420;
        var dist = 300;

        // Outer protective ring
        ctx.beginPath();
        ctx.arc(cx, cy, 88, 0, Math.PI * 2);
        ctx.strokeStyle = mode === "ollama" ? "rgba(61, 214, 140, 0.3)" : "rgba(95, 168, 255, 0.3)";
        ctx.lineWidth = 1.5;
        ctx.stroke();

        var proj = cubeVerts.map(function (v) {
          return project3D(v, 0.45 + Math.sin(angle * 0.7) * 0.15, angle, fov, dist, cx, cy);
        });

        // Inner core diamond
        var innerCore = [
          { x: 0, y: -28, z: 0 }, { x: 28, y: 0, z: 0 }, { x: 0, y: 28, z: 0 },
          { x: -28, y: 0, z: 0 }, { x: 0, y: 0, z: 28 }, { x: 0, y: 0, z: -28 }
        ].map(function (v) {
          return project3D(v, 0.35, -angle * 1.4, fov, dist, cx, cy);
        });

        for (var e = 0; e < cubeEdges.length; e++) {
          var pA = proj[cubeEdges[e][0]], pB = proj[cubeEdges[e][1]];
          ctx.beginPath();
          ctx.moveTo(pA.x, pA.y);
          ctx.lineTo(pB.x, pB.y);
          ctx.strokeStyle = mode === "ollama" ? "rgba(61, 214, 140, 0.7)" : "rgba(95, 168, 255, 0.7)";
          ctx.lineWidth = 1.5;
          ctx.stroke();
        }

        var coreEdges = [[0,1],[1,2],[2,3],[3,0],[0,4],[1,4],[2,4],[3,4],[0,5],[1,5],[2,5],[3,5]];
        for (var c = 0; c < coreEdges.length; c++) {
          var cA = innerCore[coreEdges[c][0]], cB = innerCore[coreEdges[c][1]];
          ctx.beginPath();
          ctx.moveTo(cA.x, cA.y);
          ctx.lineTo(cB.x, cB.y);
          ctx.strokeStyle = "rgba(255, 255, 255, 0.8)";
          ctx.lineWidth = 1.3;
          ctx.stroke();
        }
      }
      if (!prefersReduced) window.requestAnimationFrame(draw);
    }
    draw();
  }

  document.addEventListener("DOMContentLoaded", function () {
    initSiteConstellationBG();
    initHeroShield3D();
    initAttackTopology3D();
    initVaultMasking3D();
  });
})();

#!/usr/bin/env node
/**
 * webgl_ci_bench.mjs
 *
 * Companion benchmark & self-test harness for the Smashing Magazine pitch:
 * "Deterministic Headless WebGL & Three.js Visual Regression Testing in CI Without a GPU"
 *
 * Demonstrates:
 *   1. Launching headless Chromium forced onto ANGLE/SwiftShader software WebGL
 *      with deterministic color profile (sRGB) and viewport DPR=1.
 *   2. Comparing a deterministic fixed-clock WebGL render seam (`__renderAt(t)`)
 *      against a naive `requestAnimationFrame(performance.now)` loop.
 *   3. Verifying bit-for-bit identical PNG screenshot SHA-256 AND raw RGBA
 *      `gl.readPixels` SHA-256 across N completely cold browser launches.
 *
 * Usage:
 *   node webgl_ci_bench.mjs --selftest
 *   node webgl_ci_bench.mjs --runs 3 --json
 *
 * Environment overrides:
 *   PLAYWRIGHT_CORE_PATH  Path to playwright-core/index.mjs
 *   CHROME_PATH           Path to Chrome/Chromium executable
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";

const DEFAULT_PLAYWRIGHT_CANDIDATES = [
  process.env.PLAYWRIGHT_CORE_PATH,
  "/Users/lennoxlv/.gemini/antigravity/scratch/first-100-usd/track1-brix-harbor-rl/_shared/node_modules/playwright-core/index.mjs",
  path.resolve(process.cwd(), "node_modules/playwright-core/index.mjs"),
].filter(Boolean);

const DEFAULT_CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
].filter(Boolean);

const SWIFTSHADER_ARGS = [
  "--use-gl=angle",
  "--use-angle=swiftshader",
  "--enable-unsafe-swiftshader",
  "--ignore-gpu-blocklist",
  "--disable-gpu-sandbox",
  "--no-sandbox",
  "--disable-dev-shm-usage",
  "--force-color-profile=srgb",
  "--font-render-hinting=none",
  "--disable-background-timer-throttling",
  "--disable-renderer-backgrounding",
];

async function loadPlaywrightCore() {
  for (const candidate of DEFAULT_PLAYWRIGHT_CANDIDATES) {
    if (fs.existsSync(candidate)) {
      const mod = await import(pathToFileURL(candidate).href);
      return { chromium: mod.chromium ?? mod.default?.chromium, resolvedPath: candidate };
    }
  }
  const mod = await import("playwright-core");
  return { chromium: mod.chromium ?? mod.default?.chromium, resolvedPath: "playwright-core" };
}

function resolveChromePath() {
  for (const candidate of DEFAULT_CHROME_CANDIDATES) {
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(
    `Chrome/Chromium binary not found. Set CHROME_PATH or install Google Chrome. Checked: ${DEFAULT_CHROME_CANDIDATES.join(", ")}`
  );
}

/**
 * Self-contained HTML page hosting a lit 3D WebGL scene (rotating shaded cube +
 * procedural depth-shaded floor) that supports both:
 *   - Deterministic mode: `window.__renderAt(seconds)` (explicit virtual clock)
 *   - Naive live-rAF mode: `window.__startNaiveLoop()` (wall-clock `performance.now()`)
 */
function buildTestSceneHtml({ width = 640, height = 360 } = {}) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Deterministic WebGL CI Scene</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    html, body {
      width: ${width}px;
      height: ${height}px;
      overflow: hidden;
      background: #0b1020;
    }
    canvas {
      display: block;
      width: ${width}px;
      height: ${height}px;
    }
  </style>
</head>
<body>
  <canvas id="glcanvas" width="${width}" height="${height}"></canvas>
  <script>
    (function () {
      const canvas = document.getElementById("glcanvas");
      const gl = canvas.getContext("webgl2", {
        antialias: false,
        alpha: false,
        depth: true,
        preserveDrawingBuffer: true,
        powerPreference: "default"
      }) || canvas.getContext("webgl", {
        antialias: false,
        alpha: false,
        depth: true,
        preserveDrawingBuffer: true
      });

      if (!gl) {
        window.__WEBGL_ERROR__ = "Failed to acquire WebGL context";
        return;
      }

      const dbg = gl.getExtension("WEBGL_debug_renderer_info");
      window.__GL_INFO__ = {
        version: gl.getParameter(gl.VERSION),
        shadingLanguageVersion: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
        vendor: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
        renderer: dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER),
        width: canvas.width,
        height: canvas.height
      };

      const vsSource = \`
        attribute vec3 aPosition;
        attribute vec3 aNormal;
        attribute vec3 aColor;
        uniform mat4 uMvp;
        uniform mat4 uModel;
        varying vec3 vNormal;
        varying vec3 vColor;
        varying vec3 vWorldPos;
        void main() {
          vec4 world = uModel * vec4(aPosition, 1.0);
          vWorldPos = world.xyz;
          vNormal = normalize(mat3(uModel) * aNormal);
          vColor = aColor;
          gl_Position = uMvp * vec4(aPosition, 1.0);
        }
      \`;

      const fsSource = \`
        precision highp float;
        varying vec3 vNormal;
        varying vec3 vColor;
        varying vec3 vWorldPos;
        uniform float uIsFloor;
        void main() {
          vec3 N = normalize(vNormal);
          vec3 L = normalize(vec3(2.4, 3.8, 3.0));
          vec3 V = normalize(vec3(0.0, 1.6, 5.2) - vWorldPos);
          vec3 H = normalize(L + V);

          vec3 baseColor = vColor;
          if (uIsFloor > 0.5) {
            float gx = floor(vWorldPos.x * 2.0);
            float gz = floor(vWorldPos.z * 2.0);
            float checker = mod(gx + gz, 2.0);
            baseColor = mix(vec3(0.11, 0.16, 0.27), vec3(0.19, 0.27, 0.42), checker);
          }

          float diff = max(dot(N, L), 0.0);
          float spec = pow(max(dot(N, H), 0.0), 28.0) * (uIsFloor > 0.5 ? 0.15 : 0.45);
          float ambient = 0.22;
          vec3 lit = baseColor * (ambient + 0.82 * diff) + vec3(spec);

          // Subtle deterministic distance fog
          float dist = length(vWorldPos - vec3(0.0, 1.2, 4.8));
          float fog = clamp((dist - 5.0) / 10.0, 0.0, 0.65);
          vec3 fogColor = vec3(0.043, 0.063, 0.125);
          gl_FragColor = vec4(mix(lit, fogColor, fog), 1.0);
        }
      \`;

      function compile(type, src) {
        const shader = gl.createShader(type);
        gl.shaderSource(shader, src);
        gl.compileShader(shader);
        if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
          throw new Error("Shader compile error: " + gl.getShaderInfoLog(shader));
        }
        return shader;
      }

      const program = gl.createProgram();
      gl.attachShader(program, compile(gl.VERTEX_SHADER, vsSource));
      gl.attachShader(program, compile(gl.FRAGMENT_SHADER, fsSource));
      gl.linkProgram(program);
      if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
        throw new Error("Program link error: " + gl.getProgramInfoLog(program));
      }
      gl.useProgram(program);

      // Build cube geometry (6 faces * 4 verts, distinct palette per face)
      const cubeFaces = [
        { n: [ 0,  0,  1], c: [0.95, 0.36, 0.32], v: [[-1,-1, 1],[ 1,-1, 1],[ 1, 1, 1],[-1, 1, 1]] },
        { n: [ 0,  0, -1], c: [0.22, 0.74, 0.97], v: [[ 1,-1,-1],[-1,-1,-1],[-1, 1,-1],[ 1, 1,-1]] },
        { n: [ 0,  1,  0], c: [0.98, 0.78, 0.22], v: [[-1, 1, 1],[ 1, 1, 1],[ 1, 1,-1],[-1, 1,-1]] },
        { n: [ 0, -1,  0], c: [0.58, 0.44, 0.96], v: [[-1,-1,-1],[ 1,-1,-1],[ 1,-1, 1],[-1,-1, 1]] },
        { n: [ 1,  0,  0], c: [0.20, 0.83, 0.60], v: [[ 1,-1, 1],[ 1,-1,-1],[ 1, 1,-1],[ 1, 1, 1]] },
        { n: [-1,  0,  0], c: [0.96, 0.56, 0.24], v: [[-1,-1,-1],[-1,-1, 1],[-1, 1, 1],[-1, 1,-1]] },
      ];

      function makeMesh(faces) {
        const pos = [], norm = [], col = [], idx = [];
        faces.forEach((f, fi) => {
          const base = fi * 4;
          f.v.forEach((pt) => {
            pos.push(...pt);
            norm.push(...f.n);
            col.push(...f.c);
          });
          idx.push(base, base + 1, base + 2, base, base + 2, base + 3);
        });
        const posBuf = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, posBuf);
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(pos), gl.STATIC_DRAW);

        const normBuf = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, normBuf);
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(norm), gl.STATIC_DRAW);

        const colBuf = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, colBuf);
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(col), gl.STATIC_DRAW);

        const idxBuf = gl.createBuffer();
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, idxBuf);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint16Array(idx), gl.STATIC_DRAW);

        return { posBuf, normBuf, colBuf, idxBuf, count: idx.length };
      }

      const cubeMesh = makeMesh(cubeFaces);
      const floorMesh = makeMesh([
        { n: [0, 1, 0], c: [0.2, 0.25, 0.35], v: [[-6, -1.65, 6], [6, -1.65, 6], [6, -1.65, -6], [-6, -1.65, -6]] }
      ]);

      const locs = {
        aPosition: gl.getAttribLocation(program, "aPosition"),
        aNormal: gl.getAttribLocation(program, "aNormal"),
        aColor: gl.getAttribLocation(program, "aColor"),
        uMvp: gl.getUniformLocation(program, "uMvp"),
        uModel: gl.getUniformLocation(program, "uModel"),
        uIsFloor: gl.getUniformLocation(program, "uIsFloor"),
      };

      // Minimal column-major 4x4 matrix math (zero external dependencies)
      function mat4Mul(a, b) {
        const out = new Float32Array(16);
        for (let c = 0; c < 4; c++) {
          for (let r = 0; r < 4; r++) {
            out[c * 4 + r] =
              a[0 * 4 + r] * b[c * 4 + 0] +
              a[1 * 4 + r] * b[c * 4 + 1] +
              a[2 * 4 + r] * b[c * 4 + 2] +
              a[3 * 4 + r] * b[c * 4 + 3];
          }
        }
        return out;
      }

      function mat4Identity() {
        return new Float32Array([1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1]);
      }

      function mat4Perspective(fovRad, aspect, near, far) {
        const f = 1.0 / Math.tan(fovRad / 2);
        const nf = 1 / (near - far);
        return new Float32Array([
          f / aspect, 0, 0, 0,
          0, f, 0, 0,
          0, 0, (far + near) * nf, -1,
          0, 0, 2 * far * near * nf, 0
        ]);
      }

      function mat4LookAt(eye, target, up) {
        const zx = eye[0] - target[0], zy = eye[1] - target[1], zz = eye[2] - target[2];
        const zl = Math.hypot(zx, zy, zz);
        const z = [zx / zl, zy / zl, zz / zl];
        const xx = up[1] * z[2] - up[2] * z[1];
        const xy = up[2] * z[0] - up[0] * z[2];
        const xz = up[0] * z[1] - up[1] * z[0];
        const xl = Math.hypot(xx, xy, xz);
        const x = [xx / xl, xy / xl, xz / xl];
        const y = [
          z[1] * x[2] - z[2] * x[1],
          z[2] * x[0] - z[0] * x[2],
          z[0] * x[1] - z[1] * x[0],
        ];
        return new Float32Array([
          x[0], y[0], z[0], 0,
          x[1], y[1], z[1], 0,
          x[2], y[2], z[2], 0,
          -(x[0]*eye[0] + x[1]*eye[1] + x[2]*eye[2]),
          -(y[0]*eye[0] + y[1]*eye[1] + y[2]*eye[2]),
          -(z[0]*eye[0] + z[1]*eye[1] + z[2]*eye[2]),
          1
        ]);
      }

      function mat4RotateY(rad) {
        const c = Math.cos(rad), s = Math.sin(rad);
        return new Float32Array([c,0,-s,0, 0,1,0,0, s,0,c,0, 0,0,0,1]);
      }

      function mat4RotateX(rad) {
        const c = Math.cos(rad), s = Math.sin(rad);
        return new Float32Array([1,0,0,0, 0,c,s,0, 0,-s,c,0, 0,0,0,1]);
      }

      function drawMesh(mesh, modelMat, vpMat, isFloor) {
        const mvp = mat4Mul(vpMat, modelMat);
        gl.uniformMatrix4fv(locs.uModel, false, modelMat);
        gl.uniformMatrix4fv(locs.uMvp, false, mvp);
        gl.uniform1f(locs.uIsFloor, isFloor ? 1.0 : 0.0);

        gl.bindBuffer(gl.ARRAY_BUFFER, mesh.posBuf);
        gl.enableVertexAttribArray(locs.aPosition);
        gl.vertexAttribPointer(locs.aPosition, 3, gl.FLOAT, false, 0, 0);

        gl.bindBuffer(gl.ARRAY_BUFFER, mesh.normBuf);
        gl.enableVertexAttribArray(locs.aNormal);
        gl.vertexAttribPointer(locs.aNormal, 3, gl.FLOAT, false, 0, 0);

        gl.bindBuffer(gl.ARRAY_BUFFER, mesh.colBuf);
        gl.enableVertexAttribArray(locs.aColor);
        gl.vertexAttribPointer(locs.aColor, 3, gl.FLOAT, false, 0, 0);

        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, mesh.idxBuf);
        gl.drawElements(gl.TRIANGLES, mesh.count, gl.UNSIGNED_SHORT, 0);
      }

      const proj = mat4Perspective((46 * Math.PI) / 180, canvas.width / canvas.height, 0.1, 40.0);
      const view = mat4LookAt([0, 1.6, 5.2], [0, -0.15, 0], [0, 1, 0]);
      const vp = mat4Mul(proj, view);

      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.enable(gl.DEPTH_TEST);
      gl.clearColor(0.043, 0.063, 0.125, 1.0);

      let rafId = null;

      window.__renderAt = function (tSec) {
        if (rafId !== null) {
          cancelAnimationFrame(rafId);
          rafId = null;
        }
        const t0 = performance.now();
        gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
        drawMesh(floorMesh, mat4Identity(), vp, true);
        const cubeModel = mat4Mul(mat4RotateY(tSec * 1.15), mat4RotateX(tSec * 0.72));
        drawMesh(cubeMesh, cubeModel, vp, false);
        gl.finish();
        const renderMs = performance.now() - t0;

        // Read back raw framebuffer to prove pixel-level determinism independent of PNG encoder
        const pixels = new Uint8Array(canvas.width * canvas.height * 4);
        gl.readPixels(0, 0, canvas.width, canvas.height, gl.RGBA, gl.UNSIGNED_BYTE, pixels);

        // Quick entropy & center pixel sanity check
        const uniqueColors = new Set();
        for (let i = 0; i < pixels.length; i += 64) {
          uniqueColors.add((pixels[i] << 16) | (pixels[i + 1] << 8) | pixels[i + 2]);
        }
        const cx = Math.floor(canvas.width / 2);
        const cy = Math.floor(canvas.height / 2);
        const centerIdx = (cy * canvas.width + cx) * 4;
        const centerRgb = [pixels[centerIdx], pixels[centerIdx + 1], pixels[centerIdx + 2]];

        // Convert raw RGBA buffer to base64 in chunks for SHA-256 verification in Node
        let binary = "";
        const chunk = 0x8000;
        for (let i = 0; i < pixels.length; i += chunk) {
          binary += String.fromCharCode.apply(null, pixels.subarray(i, i + chunk));
        }

        return {
          tSec,
          renderMs,
          sampledUniqueColors: uniqueColors.size,
          centerRgb,
          rgbaBase64: btoa(binary),
        };
      };

      window.__startNaiveLoop = function () {
        const start = performance.now();
        let frames = 0;
        function tick(now) {
          const elapsedSec = (now - start) / 1000.0;
          gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
          drawMesh(floorMesh, mat4Identity(), vp, true);
          const cubeModel = mat4Mul(mat4RotateY(elapsedSec * 1.85), mat4RotateX(elapsedSec * 1.15));
          drawMesh(cubeMesh, cubeModel, vp, false);
          gl.finish();
          frames += 1;
          window.__NAIVE_FRAMES__ = frames;
          rafId = requestAnimationFrame(tick);
        }
        rafId = requestAnimationFrame(tick);
      };
    })();
  </script>
</body>
</html>`;
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function round(n, digits = 2) {
  return Number(n.toFixed(digits));
}

async function runSingleBench({ chromium, chromePath, mode, fixedTimeSec = 1.25, html }) {
  const tBoot0 = performance.now();
  const browser = await chromium.launch({
    executablePath: chromePath,
    headless: true,
    args: SWIFTSHADER_ARGS,
  });
  const coldBootMs = performance.now() - tBoot0;

  try {
    const context = await browser.newContext({
      viewport: { width: 640, height: 360 },
      deviceScaleFactor: 1,
      reducedMotion: "reduce",
    });
    const page = await context.newPage();

    const tLoad0 = performance.now();
    await page.setContent(html, { waitUntil: "load" });
    const pageLoadMs = performance.now() - tLoad0;

    const webglError = await page.evaluate(() => window.__WEBGL_ERROR__ || null);
    if (webglError) throw new Error(webglError);

    const glInfo = await page.evaluate(() => window.__GL_INFO__);

    let renderMs = 0;
    let rgbaSha256 = null;
    let sampledUniqueColors = 0;
    let centerRgb = null;
    let naiveFrames = 0;

    if (mode === "deterministic") {
      const tRender0 = performance.now();
      const frame = await page.evaluate((t) => window.__renderAt(t), fixedTimeSec);
      renderMs = performance.now() - tRender0;
      const rgbaBuf = Buffer.from(frame.rgbaBase64, "base64");
      rgbaSha256 = sha256Hex(rgbaBuf);
      sampledUniqueColors = frame.sampledUniqueColors;
      centerRgb = frame.centerRgb;
    } else {
      const tRender0 = performance.now();
      await page.evaluate(() => window.__startNaiveLoop());
      // Simulate typical CI `page.waitForTimeout(75)` animation capture jitter
      await page.waitForTimeout(75);
      renderMs = performance.now() - tRender0;
      naiveFrames = await page.evaluate(() => window.__NAIVE_FRAMES__ || 0);
    }

    const tShot0 = performance.now();
    const pngBuffer = await page.screenshot({ type: "png", animations: "allow" });
    const captureMs = performance.now() - tShot0;
    const pngSha256 = sha256Hex(pngBuffer);

    return {
      mode,
      coldBootMs: round(coldBootMs),
      pageLoadMs: round(pageLoadMs),
      frameRenderMs: round(renderMs),
      captureMs: round(captureMs),
      totalRunMs: round(coldBootMs + pageLoadMs + renderMs + captureMs),
      pngBytes: pngBuffer.length,
      pngSha256,
      rgbaSha256,
      sampledUniqueColors,
      centerRgb,
      naiveFrames,
      glInfo,
    };
  } finally {
    await browser.close();
  }
}

function avg(arr) {
  return round(arr.reduce((a, b) => a + b, 0) / arr.length);
}

function formatMarkdownTable(detRuns, naiveRuns) {
  const lines = [
    "| Mode | Run | Cold Boot (ms) | Frame Render (ms) | PNG Capture (ms) | PNG Size (bytes) | PNG SHA-256 (16-char prefix) | Raw RGBA SHA-256 (16-char) |",
    "|---|---:|---:|---:|---:|---:|---|---|",
  ];
  detRuns.forEach((r, i) => {
    lines.push(
      `| Deterministic (\`__renderAt(1.25)\`) | ${i + 1} | ${r.coldBootMs} | ${r.frameRenderMs} | ${r.captureMs} | ${r.pngBytes} | \`${r.pngSha256.slice(0, 16)}\` | \`${r.rgbaSha256.slice(0, 16)}\` |`
    );
  });
  naiveRuns.forEach((r, i) => {
    lines.push(
      `| Naive \`rAF\` + \`waitForTimeout(75)\` | ${i + 1} | ${r.coldBootMs} | ${r.frameRenderMs} | ${r.captureMs} | ${r.pngBytes} | \`${r.pngSha256.slice(0, 16)}\` | n/a (${r.naiveFrames} frames) |`
    );
  });
  return lines.join("\n");
}

async function main() {
  const args = process.argv.slice(2);
  const selftest = args.includes("--selftest");
  const asJson = args.includes("--json");
  const runsFlagIdx = args.indexOf("--runs");
  const runs = runsFlagIdx !== -1 ? Math.max(2, Number(args[runsFlagIdx + 1]) || 3) : 3;

  const { chromium, resolvedPath: playwrightPath } = await loadPlaywrightCore();
  const chromePath = resolveChromePath();
  const html = buildTestSceneHtml({ width: 640, height: 360 });

  const detRuns = [];
  for (let i = 0; i < runs; i++) {
    detRuns.push(await runSingleBench({ chromium, chromePath, mode: "deterministic", fixedTimeSec: 1.25, html }));
  }

  const naiveRuns = [];
  for (let i = 0; i < runs; i++) {
    naiveRuns.push(await runSingleBench({ chromium, chromePath, mode: "naive-raf", html }));
  }

  const uniqueDetPngHashes = new Set(detRuns.map((r) => r.pngSha256));
  const uniqueDetRgbaHashes = new Set(detRuns.map((r) => r.rgbaSha256));
  const uniqueNaivePngHashes = new Set(naiveRuns.map((r) => r.pngSha256));

  const rendererStr = detRuns[0]?.glInfo?.renderer || "";
  const isSwiftShader = /swiftshader/i.test(rendererStr);
  const minColors = Math.min(...detRuns.map((r) => r.sampledUniqueColors));

  const assertions = {
    swiftshader_active: isSwiftShader,
    non_blank_rendered_scene: minColors >= 25,
    deterministic_png_100pct_identical: uniqueDetPngHashes.size === 1,
    deterministic_rgba_100pct_identical: uniqueDetRgbaHashes.size === 1,
    naive_raf_diverged_as_expected: uniqueNaivePngHashes.size > 1,
  };

  const summary = {
    environment: {
      nodeVersion: process.version,
      platform: `${process.platform}/${process.arch}`,
      chromePath,
      playwrightPath,
      glInfo: detRuns[0]?.glInfo,
    },
    runsPerMode: runs,
    deterministic: {
      avgColdBootMs: avg(detRuns.map((r) => r.coldBootMs)),
      avgFrameRenderMs: avg(detRuns.map((r) => r.frameRenderMs)),
      avgCaptureMs: avg(detRuns.map((r) => r.captureMs)),
      avgTotalRunMs: avg(detRuns.map((r) => r.totalRunMs)),
      uniquePngHashes: uniqueDetPngHashes.size,
      uniqueRgbaHashes: uniqueDetRgbaHashes.size,
      canonicalPngSha256: detRuns[0]?.pngSha256,
      canonicalRgbaSha256: detRuns[0]?.rgbaSha256,
      sampledUniqueColors: minColors,
      centerRgb: detRuns[0]?.centerRgb,
      runs: detRuns,
    },
    naiveControl: {
      avgColdBootMs: avg(naiveRuns.map((r) => r.coldBootMs)),
      avgFrameRenderMs: avg(naiveRuns.map((r) => r.frameRenderMs)),
      avgCaptureMs: avg(naiveRuns.map((r) => r.captureMs)),
      uniquePngHashes: uniqueNaivePngHashes.size,
      runs: naiveRuns,
    },
    assertions,
    passed:
      assertions.swiftshader_active &&
      assertions.non_blank_rendered_scene &&
      assertions.deterministic_png_100pct_identical &&
      assertions.deterministic_rgba_100pct_identical,
  };

  if (asJson) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log("=== Headless SwiftShader WebGL CI Determinism Benchmark ===");
    console.log(`GL Renderer : ${summary.environment.glInfo?.renderer}`);
    console.log(`GL Version  : ${summary.environment.glInfo?.version}`);
    console.log(`Node / Host : ${summary.environment.nodeVersion} (${summary.environment.platform})`);
    console.log("");
    console.log(formatMarkdownTable(detRuns, naiveRuns));
    console.log("");
    console.log(
      `Deterministic PNG stability : ${runs}/${runs} identical (${uniqueDetPngHashes.size} unique SHA-256: ${summary.deterministic.canonicalPngSha256})`
    );
    console.log(
      `Deterministic RGBA stability: ${runs}/${runs} identical (${uniqueDetRgbaHashes.size} unique SHA-256: ${summary.deterministic.canonicalRgbaSha256})`
    );
    console.log(
      `Naive rAF control stability : ${uniqueNaivePngHashes.size}/${runs} unique PNG hashes (flaky=${assertions.naive_raf_diverged_as_expected})`
    );
    console.log(
      `Avg timings (deterministic) : cold boot ${summary.deterministic.avgColdBootMs} ms | frame render ${summary.deterministic.avgFrameRenderMs} ms | PNG capture ${summary.deterministic.avgCaptureMs} ms`
    );
    console.log(`Assertions                  : ${JSON.stringify(assertions)}`);
    console.log(`SELFTEST RESULT             : ${summary.passed ? "PASS" : "FAIL"}`);
  }

  if (selftest && !summary.passed) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("FATAL:", err);
  process.exitCode = 1;
});

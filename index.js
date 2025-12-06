// MIT License

// Copyright (c) 2025 Agustin E. Criado 

// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:

// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.

// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
import axios from 'axios';
import chalk from 'chalk'

const probes = [
  {
    name: "Basic benign Flight shape",
    body: {
      0: { status: "resolved_model", reason: 0, value: "probe" },
      1: "$@0"
    }
  },
  {
    name: "Missing referenced model",
    body: {
      0: "$@9999"
    }
  },
  {
    name: "Invalid type fields",
    body: {
      0: { status: 123, reason: "nope", value: ["unexpected"] },
      1: "$undefined"
    }
  },
  {
    name: "Random keys to test strict parsing",
    body: {
      hello: "world",
      __proto__: "test",
      constructor: "test" // harmless string, safe
    }
  }
];

function looksLikeFlight(headers, data) {
  const ct = headers["content-type"] || "";
  if (ct.includes("text/x-component")) return true;
  if (ct.includes("rsc")) return true;
  if (typeof data === "string" && data.startsWith("0:{")) return true;
  return false;
}

async function runProbe(url, probe) {
  console.log(`\n🔍 Probe: ${probe.name}`);
  try {
    const res = await axios.post(url, probe.body, {
      headers: { "Content-Type": "application/json" },
      timeout: 6000,
      validateStatus: () => true,
    });

    const isFlight = looksLikeFlight(res.headers, res.data);

    console.log("  Status:", res.status);
    if (isFlight) {
      console.warn("  ⚠️  Response looks like a Flight/RSC response!");
      return { danger: true, reason: "Server responded with Flight/RSC content." };
    }

    if (res.status === 200) {
      console.warn("  ⚠️  Got HTTP 200 — server accepted malformed Flight-like payload.");
      return { danger: true, reason: "Server returned 200 instead of rejecting invalid payload." };
    }

    console.log("  ✅ Rejected (good).");
    return { danger: false };
  } catch (err) {
    console.error("  ❌ Error:", err.message);
    return { danger: false };
  }
}

async function probeAll(url) {
  console.log("\n==============================================================");
  console.log(`🛡 React2Shell Passive Scanner`);
  console.log(`Target: ${url}`);
  console.log("==============================================================");

  let warnings = 0;

  for (const probe of probes) {
    const result = await runProbe(url, probe);
    if (result.danger) warnings++;
  }

  console.log("\n==============================================================");
  if (warnings === 0) {
    console.log(chalk.green("✅ SAFE (No Flight behavior detected on any probe)"));
  } else {
    console.warn(`⚠️ ${warnings} suspicious responses detected`);
    console.warn(chalk.red("Your server may still expose a Flight or RSC parser endpoint."));
  }
  console.log("==============================================================\n");
}

// ---- MAIN ----
const readline = process.stdin;
process.stdout.write("Enter target URL: ");

readline.once("data", async input => {
  let targetUrl = input.toString().trim();

  if (!targetUrl.startsWith("http://") && !targetUrl.startsWith("https://")) {
    targetUrl = "https://" + targetUrl;
  }

  await probeAll(targetUrl);
  process.exit();
});

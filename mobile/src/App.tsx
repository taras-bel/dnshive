import { createSignal, For, Show, onMount, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Line = { line: string; kind: string };

const ACTIONS = ["check", "get", "add", "delete", "replace", "find-dcs"];
const TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR", "SRV"];

export default function App() {
  const [server, setServer] = createSignal("8.8.8.8");
  const [zone, setZone] = createSignal("");
  const [domain, setDomain] = createSignal("");
  const [action, setAction] = createSignal("check");
  const [rtype, setRtype] = createSignal("A");
  const [name, setName] = createSignal("");
  const [value, setValue] = createSignal("");
  const [ttl, setTtl] = createSignal(300);
  const [tcp, setTcp] = createSignal(false);
  const [tsigKey, setTsigKey] = createSignal("");
  const [tsigSecret, setTsigSecret] = createSignal("");
  const [tsigAlg, setTsigAlg] = createSignal("hmac-sha256");

  const [running, setRunning] = createSignal(false);
  const [status, setStatus] = createSignal("idle");
  const [lines, setLines] = createSignal<Line[]>([]);
  const [exportPath, setExportPath] = createSignal("");

  let unlisten: (() => void) | undefined;
  onMount(async () => {
    const u1 = await listen<Line>("job-line", (e) => setLines((l) => [...l, e.payload]));
    const u2 = await listen<string>("job-status", (e) => setStatus(e.payload));
    const u3 = await listen<string>("job-finished", (e) => {
      setRunning(false);
      setStatus(e.payload ? "error: " + e.payload : "finished");
    });
    unlisten = () => { u1(); u2(); u3(); };
  });
  onCleanup(() => unlisten?.());

  async function start() {
    setLines([]);
    setExportPath("");
    setRunning(true);
    setStatus("starting...");
    try {
      await invoke("start_job", {
        cfg: {
          server: server(),
          zone: zone(),
          domain: domain(),
          action: action(),
          rtype: rtype(),
          name: name(),
          value: value(),
          ttl: ttl(),
          tcp: tcp(),
          tsigKey: tsigKey(),
          tsigSecret: tsigSecret(),
          tsigAlg: tsigAlg(),
        },
      });
    } catch (e) {
      setRunning(false);
      setStatus("error: " + String(e));
    }
  }

  async function stop() {
    await invoke("stop_job");
    setStatus("stopping...");
  }

  async function exportLog() {
    const text = lines().map((l) => l.line).join("\n");
    const path = await invoke<string>("export_log", { text });
    setExportPath(path);
  }

  return (
    <main>
      <header>
        <h1>DnsHive</h1>
        <p class="sub">DC discovery &amp; DNS update abuse</p>
      </header>

      <section class="card">
        <div class="row">
          <label>DNS server
            <input value={server()} onInput={(e) => setServer(e.currentTarget.value)}
              placeholder="10.0.0.10[:53]" autocapitalize="off" spellcheck={false} />
          </label>
          <label>Zone
            <input value={zone()} onInput={(e) => setZone(e.currentTarget.value)}
              placeholder="corp.local" autocapitalize="off" spellcheck={false} />
          </label>
        </div>
        <label>Domain (find-dcs)
          <input value={domain()} onInput={(e) => setDomain(e.currentTarget.value)}
            placeholder="corp.local" autocapitalize="off" spellcheck={false} />
        </label>
      </section>

      <section class="card">
        <h2>Action</h2>
        <div class="chips">
          <For each={ACTIONS}>
            {(a) => (
              <button class={action() === a ? "chip on" : "chip"} onClick={() => setAction(a)}>{a}</button>
            )}
          </For>
        </div>
        <Show when={action() !== "check" && action() !== "find-dcs"}>
          <div class="row">
            <label>Name
              <input value={name()} onInput={(e) => setName(e.currentTarget.value)}
                autocapitalize="off" spellcheck={false} />
            </label>
            <label>Type
              <select value={rtype()} onChange={(e) => setRtype(e.currentTarget.value)}>
                <For each={TYPES}>{(t) => <option value={t}>{t}</option>}</For>
              </select>
            </label>
          </div>
        </Show>
        <Show when={action() === "add" || action() === "replace"}>
          <label>Value
            <input value={value()} onInput={(e) => setValue(e.currentTarget.value)}
              autocapitalize="off" spellcheck={false} />
          </label>
        </Show>
        <Show when={action() === "delete"}>
          <label>Value (optional)
            <input value={value()} onInput={(e) => setValue(e.currentTarget.value)}
              autocapitalize="off" spellcheck={false} />
          </label>
        </Show>
        <div class="row">
          <label>TTL
            <input type="number" min="0" value={ttl()}
              onInput={(e) => setTtl(+e.currentTarget.value || 0)} />
          </label>
          <div class="row checks">
            <label><input type="checkbox" checked={tcp()} onChange={(e) => setTcp(e.currentTarget.checked)} /> force TCP</label>
          </div>
        </div>
      </section>

      <section class="card">
        <h2>TSIG (optional)</h2>
        <div class="row">
          <label>Key name
            <input value={tsigKey()} onInput={(e) => setTsigKey(e.currentTarget.value)}
              placeholder="key.zone" autocapitalize="off" spellcheck={false} />
          </label>
          <label>Algorithm
            <select value={tsigAlg()} onChange={(e) => setTsigAlg(e.currentTarget.value)}>
              <option value="hmac-sha256">hmac-sha256</option>
              <option value="hmac-sha1">hmac-sha1</option>
              <option value="hmac-md5">hmac-md5</option>
            </select>
          </label>
        </div>
        <label>Secret (base64)
          <input type="password" value={tsigSecret()} onInput={(e) => setTsigSecret(e.currentTarget.value)} />
        </label>
        <div class="row">
          <button class="primary" disabled={running() || (action() === "find-dcs" ? !domain() : !server())} onClick={start}>Run</button>
          <button disabled={!running()} onClick={stop}>Stop</button>
        </div>
        <p class="status">status: {status()}</p>
      </section>

      <section class="card">
        <div class="row between">
          <h2>Output ({lines().length})</h2>
          <button disabled={lines().length === 0} onClick={exportLog}>Export</button>
        </div>
        <Show when={exportPath()}><p class="path">{exportPath()}</p></Show>
        <Show when={lines().length > 0} fallback={<p class="empty">Nothing yet.</p>}>
          <pre class="log">
            <For each={lines()}>{(l) => <span class={l.kind === "err" ? "err" : ""}>{l.line}{"\n"}</span>}</For>
          </pre>
        </Show>
      </section>

      <footer>Authorized testing only.</footer>
    </main>
  );
}

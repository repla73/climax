export const html=`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>CLImax Cloudflare</title>
<h1>CLImax</h1><p>Cloudflare connection</p><p id="status" role="status">Connecting…</p>
<label>Host <select id="hosts"></select></label>
<p>Enter a configured command as JSON, for example <code>{"commands":[{"kind":"exec","executable":"/usr/bin/printf","argv":["hello"]}]}</code>. Legacy hosts support original reads only.</p>
<label>Request <textarea id="request" rows="12" cols="90" spellcheck="false"></textarea></label>
<p><button id="send">Submit once</button> <button id="reconnect">Reconnect / refresh</button></p>
<label>Operation <select id="operations"></select></label>
<p><button id="status-op">Status</button> <button id="output">Collect output</button> <button id="cancel">Cancel</button> <button id="retire">Forget completed reference</button></p>
<pre id="result" aria-live="polite"></pre><script type="module" src="/client.js"></script></html>`;

// A made-up plug with a small HTTP API on the LAN:
//   GET  /api/relay        -> {"on": true, "watts": 12.5}
//   POST /api/relay {"on": false}
// Each command is a list of requests the gateway makes to the plug's
// address. The codec is called again with each answer appended to
// input.ip.results, from the start, until it says done or failed.

function ask(ip, i, request) {
  var r = (ip.results || [])[i];
  if (!r) return { pending: { data: { status: 'pending', intents: [request] } } };
  if (!r.ok) return { pending: { data: { status: 'failed', reason: 'undeliverable', error: r.error } } };
  if (r.status !== 200) return { pending: { data: { status: 'failed', reason: 'error', error: 'HTTP ' + r.status } } };
  return { body: JSON.parse(r.body) };
}

function encodeDownlink(input) {
  var ip = input.ip;
  var read = { op: 'ip.http', method: 'GET', path: '/api/relay', port: 80 };
  if (ip.command === 'status') {
    var s = ask(ip, 0, read);
    return s.pending || { data: { status: 'done', data: s.body } };
  }
  if (ip.command === 'switch.on' || ip.command === 'switch.off') {
    var on = ip.command === 'switch.on';
    var set = ask(ip, 0, { op: 'ip.http', method: 'POST', path: '/api/relay', port: 80,
                           headers: { 'content-type': 'application/json' }, body: JSON.stringify({ on: on }) });
    if (set.pending) return set.pending;
    var now = ask(ip, 1, read);
    return now.pending || { data: { status: 'done', data: now.body } };
  }
  return { data: { status: 'failed', reason: 'unknown', error: 'status, switch.on or switch.off' } };
}

// Nothing pushes from the plug: it is asked.
function decodeUplink() {
  return { data: {} };
}

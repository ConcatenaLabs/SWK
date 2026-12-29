// Streaming response bounds on EsploraClient under Node's fetch (SWK #116 and #121):
//   1. `setRequestTimeout(0)` is refused; `setRequestTimeout(1)` is accepted.
//   2. A server that sends `200 OK` headers immediately and trickles body chunks past the timeout
//      is aborted at ~1 s with `RequestTimedOut`, closes the client stream, and emits no
//      `unhandledRejection`.
//   3. A server that delays headers past the timeout is aborted at ~1 s with `RequestTimedOut`.
//   4. An HTTP 500 response whose error body trickles past the timeout propagates
//      `RequestTimedOut` rather than hanging or swallowing the timeout.
//   5. Responses exceeding the 128 MiB cap — both via declared `Content-Length` and via an
//      endless chunked stream without `Content-Length` — abort early with `ResponseTooLarge` and
//      close the stream.
//   6. Honest chunked responses succeed and leave no dangling timer handles keeping Node's event
//      loop open.

const assert = require('assert');
const http = require('http');
const lwk = require('lwk_node');

const MAX_ANSWER_BYTES = 128 * 1024 * 1024;
const TEST_AGE_RECIPIENT = 'age1pyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8r66x';

const unhandled = [];
process.on('unhandledRejection', (reason) => {
    unhandled.push(reason);
});

function listenLocal(handler) {
    return new Promise((resolve, reject) => {
        const sockets = new Set();
        const server = http.createServer(handler);
        server.on('connection', (sock) => {
            sockets.add(sock);
            sock.on('close', () => sockets.delete(sock));
        });
        server.on('error', reject);
        server.listen(0, '127.0.0.1', () => {
            const { port } = server.address();
            resolve({
                url: `http://127.0.0.1:${port}`,
                close: () => new Promise((res) => {
                    for (const sock of sockets) {
                        sock.destroy();
                    }
                    server.close(() => res());
                }),
            });
        });
    });
}

async function waitForFlag(predicate, timeoutMs = 1500) {
    const start = Date.now();
    while (!predicate()) {
        if (Date.now() - start > timeoutMs) {
            return false;
        }
        await new Promise((r) => setTimeout(r, 20));
    }
    return true;
}

async function main() {
    const network = lwk.Network.testnet();
    const mnemonic = new lwk.Mnemonic(
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
    );
    const signer = new lwk.Signer(mnemonic, network);
    const desc = signer.wpkhSlip77Descriptor();
    const wollet = new lwk.Wollet(network, desc);

    // 1. Timeout validation.
    {
        const client = new lwk.EsploraClient(network, 'http://127.0.0.1:1', false, 1, false);
        assert.throws(() => client.setRequestTimeout(0), /timeout of 0 seconds/);
        client.setRequestTimeout(1);
    }

    // 2. Trickling 200 OK body under Node's fetch aborts at `setRequestTimeout(1)`.
    {
        let clientClosed = false;
        const srv = await listenLocal((req, res) => {
            res.writeHead(200, {
                'Content-Type': 'application/json',
                'Transfer-Encoding': 'chunked',
            });
            res.write('[');
            const timer = setInterval(() => {
                if (!res.destroyed) {
                    res.write(' ');
                }
            }, 50);
            timer.unref();
            const markClosed = () => {
                clientClosed = true;
                clearInterval(timer);
            };
            res.on('close', markClosed);
            req.on('close', markClosed);
        });
        try {
            const client = new lwk.EsploraClient(network, srv.url, false, 1, false);
            client.setRequestTimeout(1);
            const t0 = Date.now();
            await assert.rejects(
                () => client.fullScan(wollet),
                (err) => {
                    assert.match(String(err), /timed out after 1s/);
                    return true;
                }
            );
            const elapsed = Date.now() - t0;
            assert.ok(
                elapsed >= 800 && elapsed < 4000,
                `expected ~1s timeout on trickling body, took ${elapsed}ms`
            );
            assert.ok(
                await waitForFlag(() => clientClosed),
                'server observed client close the trickling 200 stream'
            );
        } finally {
            await srv.close();
        }
    }

    // 3. Delayed headers past `setRequestTimeout(1)` abort cleanly.
    {
        const srv = await listenLocal((_req, res) => {
            const timer = setTimeout(() => {
                if (!res.destroyed) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end('[]');
                }
            }, 5000);
            timer.unref();
            res.on('close', () => clearTimeout(timer));
        });
        try {
            const client = new lwk.EsploraClient(network, srv.url, false, 1, false);
            client.setRequestTimeout(1);
            const t0 = Date.now();
            await assert.rejects(() => client.fullScan(wollet), /timed out after 1s/);
            const elapsed = Date.now() - t0;
            assert.ok(
                elapsed >= 800 && elapsed < 4000,
                `expected ~1s timeout on stalled headers, took ${elapsed}ms`
            );
        } finally {
            await srv.close();
        }
    }

    // 4. Trickling HTTP 500 error body propagates `RequestTimedOut` instead of hanging.
    {
        let clientClosed = false;
        const srv = await listenLocal((req, res) => {
            res.writeHead(500, {
                'Content-Type': 'text/plain',
                'Transfer-Encoding': 'chunked',
            });
            res.write('backend error: ');
            const timer = setInterval(() => {
                if (!res.destroyed) {
                    res.write('x');
                }
            }, 50);
            timer.unref();
            const markClosed = () => {
                clientClosed = true;
                clearInterval(timer);
            };
            res.on('close', markClosed);
            req.on('close', markClosed);
        });
        try {
            const client = new lwk.EsploraClient(network, srv.url, false, 1, false);
            client.setRequestTimeout(1);
            const t0 = Date.now();
            await assert.rejects(() => client.fullScan(wollet), /timed out after 1s/);
            const elapsed = Date.now() - t0;
            assert.ok(
                elapsed >= 800 && elapsed < 4000,
                `expected ~1s timeout on trickling 500 body, took ${elapsed}ms`
            );
            assert.ok(
                await waitForFlag(() => clientClosed),
                'server observed client close the trickling 500 stream'
            );
        } finally {
            await srv.close();
        }
    }

    // 5a. Oversized declared `Content-Length` (> 128 MiB) is refused immediately.
    {
        let clientClosed = false;
        const srv = await listenLocal((req, res) => {
            res.writeHead(200, {
                'Content-Type': 'application/json',
                'Content-Length': String(MAX_ANSWER_BYTES + 1024),
            });
            res.flushHeaders();
            const markClosed = () => {
                clientClosed = true;
            };
            res.on('close', markClosed);
            req.on('close', markClosed);
        });
        try {
            const client = new lwk.EsploraClient(network, srv.url, false, 1, false);
            await assert.rejects(
                () => client.fullScan(wollet),
                new RegExp(`larger than ${MAX_ANSWER_BYTES} bytes: refused`)
            );
            assert.ok(
                await waitForFlag(() => clientClosed),
                'server observed client close after oversized Content-Length'
            );
        } finally {
            await srv.close();
        }
    }

    // 5b. Endless chunked stream (no `Content-Length`) is cut off as soon as it passes 128 MiB.
    {
        let clientClosed = false;
        let bytesWritten = 0;
        const chunk = Buffer.alloc(1024 * 1024, 0x20); // 1 MiB of spaces
        const srv = await listenLocal((req, res) => {
            res.writeHead(200, {
                'Content-Type': 'application/json',
                'Transfer-Encoding': 'chunked',
            });
            res.write('[');
            const pump = () => {
                while (!res.destroyed && !clientClosed && bytesWritten < MAX_ANSWER_BYTES * 2) {
                    bytesWritten += chunk.length;
                    if (!res.write(chunk)) {
                        res.once('drain', pump);
                        return;
                    }
                }
            };
            const markClosed = () => {
                clientClosed = true;
            };
            res.on('close', markClosed);
            req.on('close', markClosed);
            pump();
        });
        try {
            const client = new lwk.EsploraClient(network, srv.url, false, 1, false);
            await assert.rejects(
                () => client.fullScan(wollet),
                new RegExp(`larger than ${MAX_ANSWER_BYTES} bytes: refused`)
            );
            assert.ok(
                await waitForFlag(() => clientClosed),
                'server observed client close after crossing 128 MiB cap'
            );
            assert.ok(
                bytesWritten < MAX_ANSWER_BYTES * 2,
                `stream aborted early at ${bytesWritten} bytes written`
            );
        } finally {
            await srv.close();
        }
    }

    // 6. Honest chunked responses succeed and leave no dangling timers on Node's event loop.
    {
        const srv = await listenLocal((req, res) => {
            if (req.url.startsWith('/v1/server_recipient')) {
                res.writeHead(200, {
                    'Content-Type': 'text/plain',
                    'Transfer-Encoding': 'chunked',
                });
                res.write(TEST_AGE_RECIPIENT.slice(0, 20));
                res.end(TEST_AGE_RECIPIENT.slice(20));
            } else if (req.url.startsWith('/v1/last_used_index')) {
                res.writeHead(200, {
                    'Content-Type': 'application/json',
                    'Transfer-Encoding': 'chunked',
                });
                res.write('{"external":3,');
                res.end('"internal":1,"tip":null}');
            } else {
                res.writeHead(404, { 'Content-Type': 'text/plain' });
                res.end('not found');
            }
        });
        try {
            const client = new lwk.EsploraClient(network, srv.url, true, 1, false);
            const idx = await client.lastUsedIndex(desc);
            assert.strictEqual(idx.external, 3);
            assert.strictEqual(idx.internal, 1);
            assert.strictEqual(idx.tip, undefined);
        } finally {
            await srv.close();
        }
    }

    // Let one tick settle to ensure no late unhandled rejections fire, verify no leaked
    // `Timeout` handles remain on Node's event loop, and exit naturally.
    await new Promise((r) => setTimeout(r, 50));
    assert.deepStrictEqual(unhandled, [], `unexpected unhandledRejection: ${unhandled}`);
    if (typeof process.getActiveResourcesInfo === 'function') {
        const activeTimeouts = process.getActiveResourcesInfo().filter((r) => r === 'Timeout');
        assert.deepStrictEqual(
            activeTimeouts,
            [],
            `leaked active Timeout handles on Node event loop: ${activeTimeouts.join(', ')}`
        );
    }
    console.log('esplora_bounded_body: timeout, size cap, error truncation, and clean timer teardown passed');
}

main().catch((err) => {
    console.error(err);
    process.exitCode = 1;
});

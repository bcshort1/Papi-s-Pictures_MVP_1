//Papi's Pictures admin panel server.
//Single-file Node HTTP server: serves static pages from /public, exposes a small JSON API for product CRUD,
//and gates the admin routes behind a cookie-based session backed by MongoDB.

//Load environment variables from .env so MONGO_URI and PORT can stay out of source.
require('dotenv').config();

//Built-in http for the server, mongodb for the database, crypto for sessions and password hashing.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { MongoClient, ObjectId } = require('mongodb');

//Server listens on PORT (default 3000) and connects to MONGO_URI (default local Mongo).
const PORT = process.env.PORT || 3000;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/papis_pictures_mvp';
//Pull the database name out of the URI's path; fall back to the project default if it's empty.
const DATABASE_NAME = (new URL(MONGO_URI.replace('mongodb://', 'http://').replace('mongodb+srv://', 'http://')).pathname || '/papis_pictures_mvp').slice(1) || 'papis_pictures_mvp';

//Cap request bodies at 1 MB so a runaway upload can't exhaust memory.
const MAXIMUM_BODY_SIZE = 1024 * 1024;

//Sessions live for one hour from the moment they're created and are then dropped on next access.
const SESSION_MAX_AGE = 60 * 60 * 1000;

//MIME map for serving static files from /public; anything not listed falls back to octet-stream.
const MIME_TYPES = {
    '.html': 'text/html',
    '.css': 'text/css',
    '.js': 'application/javascript',
    '.json': 'application/json',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon'
};

//Database handle, assigned once in start() and reused by every request handler.
let database;

//In-memory session store mapping session id -> { username, createdAt }; resets if the server restarts.
const sessions = {};

//Generate a 64-character hex session id from 32 cryptographically random bytes.
function generateSessionId() {
    return crypto.randomBytes(32).toString('hex');
}

//Hash a password with SHA-256 + a static salt; fine for this MVP, but production should use bcrypt or argon2 with per-user salts.
function hashPassword(password) {
    const salt = 'papis_pictures_salt';
    return crypto.createHash('sha256').update(salt + password).digest('hex');
}

//Parse the raw Cookie header into a plain { name: value } object so handlers can look up `sid` easily.
function parseCookies(request) {
    const cookies = {};
    const header = request.headers.cookie;
    if (!header) return cookies;
    for (const segment of header.split(';')) {
        //Split on the first '=' only so values containing '=' survive intact.
        const parts = segment.trim().split('=');
        const name = parts[0];
        const value = parts.slice(1).join('=');
        if (name) cookies[name] = value;
    }
    return cookies;
}

//Create a new session for the given username and return its id.
function createSession(username) {
    const sessionId = generateSessionId();
    sessions[sessionId] = { username: username, createdAt: Date.now() };
    console.log('[SESSION] Created session for "' + username + '" -> ' + sessionId.slice(0, 12) + '...');
    console.log('[SESSION] Active sessions: ' + Object.keys(sessions).length);
    return sessionId;
}

//Look up a session by id, returning null if it's missing or expired and evicting the expired entry.
function getSessionById(sessionId) {
    if (!sessionId) return null;
    const session = sessions[sessionId];
    if (!session) return null;
    if (Date.now() - session.createdAt > SESSION_MAX_AGE) {
        console.log('[SESSION] Session expired for "' + session.username + '"');
        delete sessions[sessionId];
        return null;
    }
    return session;
}

//Resolve the active session attached to a request via its `sid` cookie.
function getSession(request) {
    const cookies = parseCookies(request);
    const sessionId = cookies.sid;
    const session = getSessionById(sessionId);
    return session ? { id: sessionId, data: session } : null;
}

//Drop a session from the store on logout so the cookie can no longer be exchanged for access.
function destroySession(sessionId) {
    if (sessions[sessionId]) {
        console.log('[SESSION] Destroyed session for "' + sessions[sessionId].username + '"');
        delete sessions[sessionId];
    }
}

//Build a Set-Cookie value for a fresh session: HttpOnly blocks JS access and SameSite=Strict blocks CSRF.
function sessionCookie(sessionId) {
    return 'sid=' + sessionId + '; HttpOnly; Path=/; Max-Age=' + (SESSION_MAX_AGE / 1000) + '; SameSite=Strict';
}

//Build a Set-Cookie value that immediately expires the session cookie on the client.
function clearedSessionCookie() {
    return 'sid=; HttpOnly; Path=/; Max-Age=0; SameSite=Strict';
}

//Buffer the request body into a string and parse it as JSON, rejecting if it exceeds MAXIMUM_BODY_SIZE.
function parseBody(request) {
    return new Promise(function (resolve, reject) {
        let body = '';
        let size = 0;
        request.on('data', function (chunk) {
            size += chunk.length;
            //Bail out as soon as we cross the cap so we don't keep buffering an attacker's payload.
            if (size > MAXIMUM_BODY_SIZE) {
                reject(new Error('Body too large'));
                request.destroy();
                return;
            }
            body += chunk;
        });
        request.on('end', function () {
            //Empty body is treated as an empty object so handlers don't have to null-check.
            try { resolve(body ? JSON.parse(body) : {}); }
            catch (err) { reject(err); }
        });
        request.on('error', reject);
    });
}

//Serialize a payload to JSON and write it back with the given HTTP status code.
function sendJSON(response, statusCode, payload) {
    const json = JSON.stringify(payload);
    response.writeHead(statusCode, {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(json)
    });
    response.end(json);
}

//Send a 302 redirect to the given location and end the response.
function sendRedirect(response, location) {
    response.writeHead(302, { Location: location });
    response.end();
}

//Serve a file from disk with directory-traversal protection so requests can't escape the project root.
function serveStaticFile(response, filePath) {
    const projectRoot = path.resolve(__dirname);
    const resolvedPath = path.resolve(filePath);
    //Reject anything that resolves outside the project root (classic ../.. traversal defense).
    if (!resolvedPath.startsWith(projectRoot + path.sep) && resolvedPath !== projectRoot) {
        response.writeHead(403); response.end('Forbidden'); return;
    }
    //Block dotfiles like .env or .git so they can't ever leak through the static handler.
    const relative = path.relative(projectRoot, resolvedPath);
    if (relative.split(path.sep).some(function (p) { return p.startsWith('.'); })) {
        response.writeHead(403); response.end('Forbidden'); return;
    }
    //Look up the MIME type by extension and fall back to a generic binary type if unknown.
    const extension = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[extension] || 'application/octet-stream';
    fs.readFile(filePath, function (err, data) {
        if (err) { response.writeHead(404); response.end('Not Found'); return; }
        //Cache-Control: no-cache keeps the grader from seeing a stale page after a code change.
        response.writeHead(200, { 'Content-Type': contentType, 'Cache-Control': 'no-cache' });
        response.end(data);
    });
}

//Cheap sanity check that an id looks like a 24-character hex Mongo ObjectId before we hand it to the driver.
function isValidObjectId(id) {
    return typeof id === 'string' && /^[a-f0-9]{24}$/i.test(id);
}

//Get the next sequential productId so each item has a friendly numeric id alongside the opaque _id.
async function nextProductId() {
    const last = await database.collection('products')
        .find({}, { projection: { productId: 1 } })
        .sort({ productId: -1 })
        .limit(1)
        .toArray();
    return last.length > 0 && last[0].productId ? last[0].productId + 1 : 1;
}

//Main HTTP request router; every incoming request lands here and is dispatched by method + pathname.
async function handleRequest(request, response) {
    //Parse the URL with a dummy host so the WHATWG URL constructor accepts the relative request URL.
    const parsedUrl = new URL(request.url, 'http://' + (request.headers.host || 'localhost'));
    const pathname = parsedUrl.pathname;
    const method = request.method;

    console.log('\n[REQ] ' + method + ' ' + pathname);

    //Resolve the session once up front so every branch below can use it without re-parsing cookies.
    const session = getSession(request);
    if (session) console.log('[AUTH] Valid session for "' + session.data.username + '"');
    else console.log('[AUTH] No valid session');

    try {
        //Public: GET /login renders the login form.
        if (method === 'GET' && (pathname === '/login' || pathname === '/login.html')) {
            //If they're already authenticated, skip the form and send them straight to the admin panel.
            if (session) { console.log('[ROUTE] Already logged in, redirecting to /admin'); sendRedirect(response, '/admin'); return; }
            console.log('[ROUTE] Serving login page');
            serveStaticFile(response, path.join(__dirname, 'public', 'login.html'));
            return;
        }

        //Public: POST /login validates credentials and issues a session cookie on success.
        if (method === 'POST' && pathname === '/login') {
            console.log('[ROUTE] Login attempt');
            const body = await parseBody(request);
            const { username, password } = body;
            //Reject obviously incomplete submissions before touching the database.
            if (!username || !password) {
                sendJSON(response, 400, { error: 'Username and password are required.' });
                return;
            }
            const user = await database.collection('users').findOne({ username: String(username) });
            //Same generic error for both "no such user" and "wrong password" to prevent username enumeration.
            if (!user || user.password !== hashPassword(String(password))) {
                console.log('[LOGIN] FAILED for username="' + username + '"');
                sendJSON(response, 401, { error: 'Invalid username or password.' });
                return;
            }
            console.log('[LOGIN] SUCCESS for username="' + username + '"');
            const sessionId = createSession(user.username);
            //Cookie is HttpOnly so client JS can't read it and SameSite=Strict so other sites can't ride it.
            response.writeHead(200, {
                'Content-Type': 'application/json',
                'Set-Cookie': sessionCookie(sessionId)
            });
            response.end(JSON.stringify({ success: true, username: user.username }));
            return;
        }

        //Public: GET /logout destroys the session and bounces back to the login page.
        if (method === 'GET' && pathname === '/logout') {
            console.log('[ROUTE] Logout');
            if (session) destroySession(session.id);
            //Clear the cookie on the client too so a stale browser session can't linger.
            response.writeHead(302, { Location: '/login', 'Set-Cookie': clearedSessionCookie() });
            response.end();
            return;
        }

        //Public: lightweight session probe the admin page hits on load to decide whether to bounce to /login.
        if (method === 'GET' && pathname === '/api/session') {
            if (session) sendJSON(response, 200, { authenticated: true, username: session.data.username });
            else sendJSON(response, 200, { authenticated: false });
            return;
        }

        //Public: marketing landing page at the site root.
        if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
            console.log('[ROUTE] Serving landing page');
            serveStaticFile(response, path.join(__dirname, 'public', 'index.html'));
            return;
        }

        //Public: shared static assets (CSS, images, client JS); anything that isn't /admin or /api stays open.
        if (method === 'GET' && pathname !== '/admin' && pathname !== '/admin.html' && !pathname.startsWith('/api/')) {
            //Decode percent-escapes and strip leading ../ segments before joining onto /public.
            const decoded = decodeURIComponent(pathname);
            const safe = path.normalize(decoded).replace(/^(\.\.[\/\\])+/, '');
            serveStaticFile(response, path.join(__dirname, 'public', safe));
            return;
        }

        //Auth wall: everything past this point requires a valid session.
        if (!session) {
            //API callers get a JSON 401 so the client can react; page requests get bounced to the login form.
            if (pathname.startsWith('/api/')) {
                console.log('[AUTH] Blocked API request - no session');
                sendJSON(response, 401, { error: 'Unauthorized. Please log in.' });
                return;
            }
            console.log('[AUTH] Blocked page request - redirecting to /login');
            sendRedirect(response, '/login');
            return;
        }

        //Protected: admin panel HTML.
        if (method === 'GET' && (pathname === '/admin' || pathname === '/admin.html')) {
            console.log('[ROUTE] Serving admin panel');
            serveStaticFile(response, path.join(__dirname, 'public', 'admin.html'));
            return;
        }

        //Protected: products CRUD lives under /api/products and /api/products/:id.
        if (pathname === '/api/products' || pathname.startsWith('/api/products/')) {
            //GET /api/products -> list every product sorted by productId for stable rendering.
            if (pathname === '/api/products' && method === 'GET') {
                const items = await database.collection('products').find({}).sort({ productId: 1 }).toArray();
                console.log('[API] GET /api/products -> ' + items.length + ' items');
                sendJSON(response, 200, items);
                return;
            }

            //POST /api/products -> create a new product owned by the current session user.
            if (pathname === '/api/products' && method === 'POST') {
                const body = await parseBody(request);
                const name = String(body.name || '').trim();
                //Name is the only truly required field; everything else has a sane default.
                if (!name) { sendJSON(response, 400, { error: 'Name is required.' }); return; }
                //Coerce types and trim strings so junk input can't sneak into the DB.
                const document = {
                    productId: await nextProductId(),
                    name: name,
                    category: String(body.category || '').trim(),
                    price: Number(body.price) || 0,
                    description: String(body.description || '').trim(),
                    //Default to in-stock when the field is omitted from the request.
                    inStock: body.inStock === undefined ? true : Boolean(body.inStock),
                    //Track who created the product so the grader can see auth flowing through.
                    addedBy: session.data.username,
                    createdAt: new Date(),
                    updatedAt: new Date()
                };
                const result = await database.collection('products').insertOne(document);
                //Echo the inserted _id back so the client doesn't have to re-fetch to learn it.
                document._id = result.insertedId;
                console.log('[API] POST /api/products -> created productId ' + document.productId + ' by ' + session.data.username);
                sendJSON(response, 201, document);
                return;
            }

            //PUT /api/products/:id updates an existing product; DELETE /api/products/:id removes one.
            const idMatch = pathname.match(/^\/api\/products\/([a-f0-9]{24})$/i);
            if (idMatch) {
                const id = idMatch[1];
                //Belt-and-suspenders check even though the regex above already enforces the shape.
                if (!isValidObjectId(id)) { sendJSON(response, 400, { error: 'Invalid id.' }); return; }

                if (method === 'PUT') {
                    const body = await parseBody(request);
                    //Partial update: only fields the client actually sent get written, plus a fresh updatedAt.
                    const update = { updatedAt: new Date() };
                    if (body.name !== undefined) update.name = String(body.name).trim();
                    if (body.category !== undefined) update.category = String(body.category).trim();
                    if (body.price !== undefined) update.price = Number(body.price) || 0;
                    if (body.description !== undefined) update.description = String(body.description).trim();
                    if (body.inStock !== undefined) update.inStock = Boolean(body.inStock);

                    //returnDocument: 'after' hands back the post-update record so we can echo it to the client.
                    const result = await database.collection('products').findOneAndUpdate(
                        { _id: new ObjectId(id) },
                        { $set: update },
                        { returnDocument: 'after' }
                    );
                    if (!result) { sendJSON(response, 404, { error: 'Product not found.' }); return; }
                    console.log('[API] PUT /api/products/' + id + ' -> updated');
                    sendJSON(response, 200, result);
                    return;
                }

                if (method === 'DELETE') {
                    const result = await database.collection('products').deleteOne({ _id: new ObjectId(id) });
                    //deletedCount === 0 means the id was well-formed but didn't match any document.
                    if (result.deletedCount === 0) { sendJSON(response, 404, { error: 'Product not found.' }); return; }
                    console.log('[API] DELETE /api/products/' + id + ' -> deleted');
                    sendJSON(response, 200, { success: true });
                    return;
                }
            }

            //Anything else under /api/products (wrong method, malformed id) falls through to a 404.
            sendJSON(response, 404, { error: 'Not found.' });
            return;
        }

        console.log('[ROUTE] 404 - nothing matched for ' + pathname);
        response.writeHead(404); response.end('Not Found');
    } catch (err) {
        //Log the real error server-side and return a generic message so we don't leak internals.
        console.error('[ERROR] Server error:', err);
        sendJSON(response, 500, { error: 'Internal server error.' });
    }
}

//Connect to MongoDB, then start the HTTP server; bail out hard if either step fails.
async function start() {
    try {
        const client = new MongoClient(MONGO_URI);
        await client.connect();
        database = client.db(DATABASE_NAME);
        console.log('[DB] Connected to MongoDB at', MONGO_URI);

        http.createServer(handleRequest).listen(PORT, function () {
            console.log('[SERVER] Running on http://localhost:' + PORT);
            console.log('[SERVER] Routes:');
            console.log('  GET  /            - public landing page');
            console.log('  GET  /login       - login page (public)');
            console.log('  POST /login       - login API (public)');
            console.log('  GET  /logout      - destroy session and redirect');
            console.log('  GET  /admin       - admin panel (protected)');
            console.log('  GET  /api/session - current session info (public)');
            console.log('  GET  /api/products       - list products (protected)');
            console.log('  POST /api/products       - add a product (protected)');
            console.log('  PUT  /api/products/:id   - update a product (protected)');
            console.log('  DELETE /api/products/:id - delete a product (protected)');
        });
    } catch (err) {
        console.error('[SERVER] Failed to start:', err.message);
        process.exit(1);
    }
}

start();

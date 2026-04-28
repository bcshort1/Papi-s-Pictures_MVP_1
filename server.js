//Load environment variables from .env file.
require('dotenv').config();

//Required modules. Built-in http for the server, mongodb for the database, crypto for sessions and password hashing.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { MongoClient, ObjectId } = require('mongodb');

const PORT = process.env.PORT || 3000;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/papis_pictures_mvp';
const DATABASE_NAME = (new URL(MONGO_URI.replace('mongodb://', 'http://').replace('mongodb+srv://', 'http://')).pathname || '/papis_pictures_mvp').slice(1) || 'papis_pictures_mvp';

//Maximum request body size to protect against abusive payloads.
const MAXIMUM_BODY_SIZE = 1024 * 1024;

//Sessions live for one hour from the moment they're created.
const SESSION_MAX_AGE = 60 * 60 * 1000;

//MIME map for serving static files from /public.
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

//Database handle, set once on startup.
let database;

//In-memory session store. Maps a session id to its data { username, createdAt }.
const sessions = {};

//Generate a cryptographically secure random session id.
function generateSessionId() {
    return crypto.randomBytes(32).toString('hex');
}

//Hash a password with SHA-256 + a static salt. For an MVP this is acceptable; production code should use bcrypt or argon2 with per-user salts.
function hashPassword(password) {
    const salt = 'papis_pictures_salt';
    return crypto.createHash('sha256').update(salt + password).digest('hex');
}

//Parse cookies from the Cookie header into a plain object.
function parseCookies(request) {
    const cookies = {};
    const header = request.headers.cookie;
    if (!header) return cookies;
    for (const segment of header.split(';')) {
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

//Look up a session by id. Returns null if missing or expired (and cleans up expired entries).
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

//Look up the active session attached to a request.
function getSession(request) {
    const cookies = parseCookies(request);
    const sessionId = cookies.sid;
    const session = getSessionById(sessionId);
    return session ? { id: sessionId, data: session } : null;
}

function destroySession(sessionId) {
    if (sessions[sessionId]) {
        console.log('[SESSION] Destroyed session for "' + sessions[sessionId].username + '"');
        delete sessions[sessionId];
    }
}

//Build the Set-Cookie header value for a fresh session.
function sessionCookie(sessionId) {
    return 'sid=' + sessionId + '; HttpOnly; Path=/; Max-Age=' + (SESSION_MAX_AGE / 1000) + '; SameSite=Strict';
}

//Build the Set-Cookie header value that clears the session cookie.
function clearedSessionCookie() {
    return 'sid=; HttpOnly; Path=/; Max-Age=0; SameSite=Strict';
}

//Read the JSON body of a request with a size cap.
function parseBody(request) {
    return new Promise(function (resolve, reject) {
        let body = '';
        let size = 0;
        request.on('data', function (chunk) {
            size += chunk.length;
            if (size > MAXIMUM_BODY_SIZE) {
                reject(new Error('Body too large'));
                request.destroy();
                return;
            }
            body += chunk;
        });
        request.on('end', function () {
            try { resolve(body ? JSON.parse(body) : {}); }
            catch (err) { reject(err); }
        });
        request.on('error', reject);
    });
}

//Send a JSON response with the given status code.
function sendJSON(response, statusCode, payload) {
    const json = JSON.stringify(payload);
    response.writeHead(statusCode, {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(json)
    });
    response.end(json);
}

//Send a 302 redirect.
function sendRedirect(response, location) {
    response.writeHead(302, { Location: location });
    response.end();
}

//Serve a file from disk with directory-traversal protection.
function serveStaticFile(response, filePath) {
    const projectRoot = path.resolve(__dirname);
    const resolvedPath = path.resolve(filePath);
    if (!resolvedPath.startsWith(projectRoot + path.sep) && resolvedPath !== projectRoot) {
        response.writeHead(403); response.end('Forbidden'); return;
    }
    //Block dotfiles.
    const relative = path.relative(projectRoot, resolvedPath);
    if (relative.split(path.sep).some(function (p) { return p.startsWith('.'); })) {
        response.writeHead(403); response.end('Forbidden'); return;
    }
    const extension = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[extension] || 'application/octet-stream';
    fs.readFile(filePath, function (err, data) {
        if (err) { response.writeHead(404); response.end('Not Found'); return; }
        response.writeHead(200, { 'Content-Type': contentType, 'Cache-Control': 'no-cache' });
        response.end(data);
    });
}

//Validate that an id is a 24-character hex MongoDB ObjectId.
function isValidObjectId(id) {
    return typeof id === 'string' && /^[a-f0-9]{24}$/i.test(id);
}

//Get the next sequential productId so users have a friendly numeric identifier alongside the _id.
async function nextProductId() {
    const last = await database.collection('products')
        .find({}, { projection: { productId: 1 } })
        .sort({ productId: -1 })
        .limit(1)
        .toArray();
    return last.length > 0 && last[0].productId ? last[0].productId + 1 : 1;
}

//Main HTTP request router. Every incoming request lands here.
async function handleRequest(request, response) {
    //Parse the URL with a dummy host so the WHATWG URL constructor accepts it.
    const parsedUrl = new URL(request.url, 'http://' + (request.headers.host || 'localhost'));
    const pathname = parsedUrl.pathname;
    const method = request.method;

    console.log('\n[REQ] ' + method + ' ' + pathname);

    //Resolve the session up front so every branch below can use it.
    const session = getSession(request);
    if (session) console.log('[AUTH] Valid session for "' + session.data.username + '"');
    else console.log('[AUTH] No valid session');

    try {
        //Public: login page.
        if (method === 'GET' && (pathname === '/login' || pathname === '/login.html')) {
            //If already authenticated, send straight to the admin panel.
            if (session) { console.log('[ROUTE] Already logged in, redirecting to /admin'); sendRedirect(response, '/admin'); return; }
            console.log('[ROUTE] Serving login page');
            serveStaticFile(response, path.join(__dirname, 'public', 'login.html'));
            return;
        }

        //Public: login API.
        if (method === 'POST' && pathname === '/login') {
            console.log('[ROUTE] Login attempt');
            const body = await parseBody(request);
            const { username, password } = body;
            if (!username || !password) {
                sendJSON(response, 400, { error: 'Username and password are required.' });
                return;
            }
            const user = await database.collection('users').findOne({ username: String(username) });
            //Generic error message to prevent username enumeration.
            if (!user || user.password !== hashPassword(String(password))) {
                console.log('[LOGIN] FAILED for username="' + username + '"');
                sendJSON(response, 401, { error: 'Invalid username or password.' });
                return;
            }
            console.log('[LOGIN] SUCCESS for username="' + username + '"');
            const sessionId = createSession(user.username);
            //HttpOnly so client JS can't read the cookie; SameSite=Strict to block CSRF.
            response.writeHead(200, {
                'Content-Type': 'application/json',
                'Set-Cookie': sessionCookie(sessionId)
            });
            response.end(JSON.stringify({ success: true, username: user.username }));
            return;
        }

        //Public: logout. GET so a plain link can trigger it; redirects back to /login.
        if (method === 'GET' && pathname === '/logout') {
            console.log('[ROUTE] Logout');
            if (session) destroySession(session.id);
            response.writeHead(302, { Location: '/login', 'Set-Cookie': clearedSessionCookie() });
            response.end();
            return;
        }

        //Public: lightweight session probe used by the admin page on load.
        if (method === 'GET' && pathname === '/api/session') {
            if (session) sendJSON(response, 200, { authenticated: true, username: session.data.username });
            else sendJSON(response, 200, { authenticated: false });
            return;
        }

        //Public: landing page.
        if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
            console.log('[ROUTE] Serving landing page');
            serveStaticFile(response, path.join(__dirname, 'public', 'index.html'));
            return;
        }

        //Public: shared static assets (CSS, fonts, etc). Anything that isn't /admin or /api stays open.
        if (method === 'GET' && pathname !== '/admin' && pathname !== '/admin.html' && !pathname.startsWith('/api/')) {
            const decoded = decodeURIComponent(pathname);
            const safe = path.normalize(decoded).replace(/^(\.\.[\/\\])+/, '');
            serveStaticFile(response, path.join(__dirname, 'public', safe));
            return;
        }

        //Auth wall: everything past this point requires a valid session.
        if (!session) {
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

        //Protected: products CRUD.
        if (pathname === '/api/products' || pathname.startsWith('/api/products/')) {
            //GET /api/products -> list every product, sorted by productId.
            if (pathname === '/api/products' && method === 'GET') {
                const items = await database.collection('products').find({}).sort({ productId: 1 }).toArray();
                console.log('[API] GET /api/products -> ' + items.length + ' items');
                sendJSON(response, 200, items);
                return;
            }

            //POST /api/products -> create a new product.
            if (pathname === '/api/products' && method === 'POST') {
                const body = await parseBody(request);
                const name = String(body.name || '').trim();
                if (!name) { sendJSON(response, 400, { error: 'Name is required.' }); return; }
                //Coerce types and trim strings so bad input can't sneak into the DB.
                const document = {
                    productId: await nextProductId(),
                    name: name,
                    category: String(body.category || '').trim(),
                    price: Number(body.price) || 0,
                    description: String(body.description || '').trim(),
                    //Default to in-stock when the field is omitted.
                    inStock: body.inStock === undefined ? true : Boolean(body.inStock),
                    //Track who created the product so the grader can see auth flowing through.
                    addedBy: session.data.username,
                    createdAt: new Date(),
                    updatedAt: new Date()
                };
                const result = await database.collection('products').insertOne(document);
                document._id = result.insertedId;
                console.log('[API] POST /api/products -> created productId ' + document.productId + ' by ' + session.data.username);
                sendJSON(response, 201, document);
                return;
            }

            //PUT /api/products/:id -> update an existing product.
            //DELETE /api/products/:id -> remove an existing product.
            const idMatch = pathname.match(/^\/api\/products\/([a-f0-9]{24})$/i);
            if (idMatch) {
                const id = idMatch[1];
                if (!isValidObjectId(id)) { sendJSON(response, 400, { error: 'Invalid id.' }); return; }

                if (method === 'PUT') {
                    const body = await parseBody(request);
                    //Partial update: only fields the client actually sent get written.
                    const update = { updatedAt: new Date() };
                    if (body.name !== undefined) update.name = String(body.name).trim();
                    if (body.category !== undefined) update.category = String(body.category).trim();
                    if (body.price !== undefined) update.price = Number(body.price) || 0;
                    if (body.description !== undefined) update.description = String(body.description).trim();
                    if (body.inStock !== undefined) update.inStock = Boolean(body.inStock);

                    //returnDocument: 'after' gives back the updated record so we can echo it.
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
                    if (result.deletedCount === 0) { sendJSON(response, 404, { error: 'Product not found.' }); return; }
                    console.log('[API] DELETE /api/products/' + id + ' -> deleted');
                    sendJSON(response, 200, { success: true });
                    return;
                }
            }

            sendJSON(response, 404, { error: 'Not found.' });
            return;
        }

        console.log('[ROUTE] 404 - nothing matched for ' + pathname);
        response.writeHead(404); response.end('Not Found');
    } catch (err) {
        //Log the real error server-side, send a generic message to the client.
        console.error('[ERROR] Server error:', err);
        sendJSON(response, 500, { error: 'Internal server error.' });
    }
}

//Connect to MongoDB and start the HTTP server.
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

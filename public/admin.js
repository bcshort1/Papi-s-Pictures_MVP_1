//Admin panel client script.
//Handles session bootstrap, product CRUD against the JSON API, and form state for the add/edit panel.
//Pure vanilla JS so there's no build step and the file can be served straight from /public.

//Cache references to the DOM elements we touch repeatedly so we're not re-querying on every event.
var formEl = document.getElementById('productForm');
var formTitleEl = document.getElementById('formTitle');
var saveBtn = document.getElementById('saveBtn');
var cancelBtn = document.getElementById('cancelBtn');
var statusEl = document.getElementById('formStatus');
var gridEl = document.getElementById('productsGrid');
var countEl = document.getElementById('productCount');
var usernameEl = document.getElementById('username');

//Escape HTML special characters before injecting any user-controlled string into the DOM.
//This is the main defense against XSS in this file since I'm building HTML by hand below instead of using textContent.
function escapeHtml(value) {
    return String(value == null ? '' : value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

//Show a transient status message under the form; auto-clears after 3 seconds so it doesn't pile up.
function setStatus(message, kind) {
    statusEl.textContent = message || '';
    statusEl.className = 'form-status ' + (kind || '');
    if (message) setTimeout(function () { statusEl.textContent = ''; statusEl.className = 'form-status'; }, 3000);
}

//Reset the form back to "Add Product" mode after a save or cancel so the next submission creates a new record.
function resetForm() {
    formEl.reset();
    document.getElementById('editId').value = '';
    //Default the in-stock checkbox back on since most new products start in stock.
    document.getElementById('inStock').checked = true;
    formTitleEl.textContent = 'Add Product';
    saveBtn.textContent = 'Add Product';
    cancelBtn.style.display = 'none';
}

//Populate the form with an existing product so the user can edit it; the hidden editId flips us into PUT mode.
function startEdit(product) {
    document.getElementById('editId').value = product._id;
    document.getElementById('name').value = product.name || '';
    document.getElementById('category').value = product.category || '';
    document.getElementById('price').value = product.price || 0;
    document.getElementById('description').value = product.description || '';
    document.getElementById('inStock').checked = !!product.inStock;
    formTitleEl.textContent = 'Edit Product (id ' + product.productId + ')';
    saveBtn.textContent = 'Save Changes';
    cancelBtn.style.display = '';
    //Scroll the form into view so it's obvious we switched modes when the user clicks Edit on a card far down the page.
    formEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

//Cancel button just dumps any in-progress edit and returns the form to add-mode.
cancelBtn.addEventListener('click', resetForm);

//Logout button hits /logout which clears the session cookie server-side and redirects back to the login page.
document.getElementById('logoutBtn').addEventListener('click', function () {
    window.location.href = '/logout';
});

//Bootstrap: confirm the session is still valid and load the initial product list.
async function bootstrap() {
    var sessionResponse = await fetch('/api/session');
    var session = await sessionResponse.json();
    //If the cookie is gone or expired, send the user to the login page before they can poke at anything.
    if (!session.authenticated) { window.location.href = '/login'; return; }
    usernameEl.textContent = session.username;
    await loadProducts();
}

//Fetch the current product list from the API and hand it to the renderer.
async function loadProducts() {
    try {
        var response = await fetch('/api/products');
        //Session might have expired between page load and now, so re-check before parsing.
        if (response.status === 401) { window.location.href = '/login'; return; }
        var products = await response.json();
        renderProducts(products);
    } catch (err) {
        //Network/JSON failure: show a static fallback rather than a blank grid.
        gridEl.innerHTML = '<div class="empty-state">Failed to load products.</div>';
    }
}

//Build the product grid HTML from an array of product documents and wire up per-card buttons.
function renderProducts(products) {
    countEl.textContent = products.length + ' product' + (products.length === 1 ? '' : 's');
    //Empty-state copy nudges the user toward the form on the left.
    if (!products.length) {
        gridEl.innerHTML = '<div class="empty-state">No products yet. Add one using the form on the left.</div>';
        return;
    }
    //Every interpolated value goes through escapeHtml() above to prevent XSS via product fields.
    gridEl.innerHTML = products.map(function (p) {
        var stockBadge = p.inStock
            ? '<span class="badge in-stock">In stock</span>'
            : '<span class="badge out">Out of stock</span>';
        return '' +
            '<article class="product-card" data-id="' + escapeHtml(p._id) + '">' +
                '<div class="ids">' +
                    '<div><strong>Product ID:</strong> ' + escapeHtml(p.productId) + '</div>' +
                    '<div><strong>_id:</strong> ' + escapeHtml(p._id) + '</div>' +
                '</div>' +
                '<h3>' + escapeHtml(p.name) + '</h3>' +
                '<div class="meta">' +
                    '<span class="price">$' + (Number(p.price) || 0).toFixed(2) + '</span>' +
                    (p.category ? '<span>' + escapeHtml(p.category) + '</span>' : '') +
                    stockBadge +
                '</div>' +
                '<p class="description">' + escapeHtml(p.description || 'No description.') + '</p>' +
                '<div class="card-actions">' +
                    '<button type="button" class="secondary edit-btn">Edit</button>' +
                    '<button type="button" class="danger delete-btn">Delete</button>' +
                '</div>' +
            '</article>';
    }).join('');

    //Wire up Edit/Delete buttons by index so each card gets its own product reference in the closure.
    var cards = gridEl.querySelectorAll('.product-card');
    cards.forEach(function (card, index) {
        var product = products[index];
        card.querySelector('.edit-btn').addEventListener('click', function () { startEdit(product); });
        card.querySelector('.delete-btn').addEventListener('click', function () { deleteProduct(product); });
    });
}

//Confirm and DELETE a single product, then refresh the grid so the deleted card disappears.
async function deleteProduct(product) {
    //Native confirm() is plenty for an MVP; shows both ids so the user knows exactly what they're nuking.
    if (!confirm('Delete "' + product.name + '"?\n\nProduct ID: ' + product.productId + '\n_id: ' + product._id)) return;
    var response = await fetch('/api/products/' + product._id, { method: 'DELETE' });
    if (response.ok) {
        setStatus('Deleted "' + product.name + '".', 'success');
        await loadProducts();
    } else {
        //Pull the server's error message if it sent JSON, otherwise fall back to a generic line.
        var err = await response.json().catch(function () { return {}; });
        setStatus(err.error || 'Delete failed.', 'error');
    }
}

//Form submit handler; routes to POST (create) or PUT (update) based on whether the hidden editId is set.
formEl.addEventListener('submit', async function (event) {
    event.preventDefault();
    var editId = document.getElementById('editId').value;
    //Pull every field straight from the form; the server will trim and coerce types again on its side.
    var payload = {
        name: document.getElementById('name').value,
        category: document.getElementById('category').value,
        price: document.getElementById('price').value,
        description: document.getElementById('description').value,
        inStock: document.getElementById('inStock').checked
    };
    var url = editId ? '/api/products/' + editId : '/api/products';
    var method = editId ? 'PUT' : 'POST';
    var response = await fetch(url, {
        method: method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
    if (response.ok) {
        setStatus(editId ? 'Updated.' : 'Created.', 'success');
        resetForm();
        await loadProducts();
    } else {
        //Show the server's validation message if there is one so the user knows what to fix.
        var err = await response.json().catch(function () { return {}; });
        setStatus(err.error || 'Save failed.', 'error');
    }
});

//Kick everything off as soon as the script loads.
bootstrap();

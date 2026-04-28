//Admin panel client. Handles session bootstrap, product CRUD, and form state.

//Cache references to the DOM elements we touch repeatedly.
var formEl = document.getElementById('productForm');
var formTitleEl = document.getElementById('formTitle');
var saveBtn = document.getElementById('saveBtn');
var cancelBtn = document.getElementById('cancelBtn');
var statusEl = document.getElementById('formStatus');
var gridEl = document.getElementById('productsGrid');
var countEl = document.getElementById('productCount');
var usernameEl = document.getElementById('username');

//Escape HTML special characters before injecting any user-controlled string into the DOM.
//This is the main defense against XSS in this file since I'm building HTML by hand below.
function escapeHtml(value) {
    return String(value == null ? '' : value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

//Show a transient status message under the form. Auto-clears after 3 seconds.
function setStatus(message, kind) {
    statusEl.textContent = message || '';
    statusEl.className = 'form-status ' + (kind || '');
    if (message) setTimeout(function () { statusEl.textContent = ''; statusEl.className = 'form-status'; }, 3000);
}

//Reset the form back to "Add Product" mode after a save or cancel.
function resetForm() {
    formEl.reset();
    document.getElementById('editId').value = '';
    document.getElementById('inStock').checked = true;
    formTitleEl.textContent = 'Add Product';
    saveBtn.textContent = 'Add Product';
    cancelBtn.style.display = 'none';
}

//Populate the form with an existing product so the user can edit it.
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
    //Scroll the form into view so it's obvious we switched modes.
    formEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

cancelBtn.addEventListener('click', resetForm);

//Logout button: hit the API to clear the session, then bounce to login.
document.getElementById('logoutBtn').addEventListener('click', function () {
    //GET /logout clears the cookie server-side and redirects to /login.
    window.location.href = '/logout';
});

//Bootstrap: confirm session and load the product list.
async function bootstrap() {
    var sessionResponse = await fetch('/api/session');
    var session = await sessionResponse.json();
    //If the cookie is gone or expired, send the user to the login page.
    if (!session.authenticated) { window.location.href = '/login'; return; }
    usernameEl.textContent = session.username;
    await loadProducts();
}

//Fetch the current product list from the API and render it.
async function loadProducts() {
    try {
        var response = await fetch('/api/products');
        //Session might have expired between page load and now.
        if (response.status === 401) { window.location.href = '/login'; return; }
        var products = await response.json();
        renderProducts(products);
    } catch (err) {
        gridEl.innerHTML = '<div class="empty-state">Failed to load products.</div>';
    }
}

//Build the product grid HTML from an array of product documents.
function renderProducts(products) {
    countEl.textContent = products.length + ' product' + (products.length === 1 ? '' : 's');
    if (!products.length) {
        gridEl.innerHTML = '<div class="empty-state">No products yet. Add one using the form on the left.</div>';
        return;
    }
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

    //Wire up per-card buttons.
    var cards = gridEl.querySelectorAll('.product-card');
    cards.forEach(function (card, index) {
        var product = products[index];
        card.querySelector('.edit-btn').addEventListener('click', function () { startEdit(product); });
        card.querySelector('.delete-btn').addEventListener('click', function () { deleteProduct(product); });
    });
}

//Confirm and DELETE a single product, then refresh the grid.
async function deleteProduct(product) {
    if (!confirm('Delete "' + product.name + '"?\n\nProduct ID: ' + product.productId + '\n_id: ' + product._id)) return;
    var response = await fetch('/api/products/' + product._id, { method: 'DELETE' });
    if (response.ok) {
        setStatus('Deleted "' + product.name + '".', 'success');
        await loadProducts();
    } else {
        var err = await response.json().catch(function () { return {}; });
        setStatus(err.error || 'Delete failed.', 'error');
    }
}

//Form submit handler. Routes to POST (create) or PUT (update) based on whether editId is set.
formEl.addEventListener('submit', async function (event) {
    event.preventDefault();
    var editId = document.getElementById('editId').value;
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
        var err = await response.json().catch(function () { return {}; });
        setStatus(err.error || 'Save failed.', 'error');
    }
});

//Kick everything off.
bootstrap();

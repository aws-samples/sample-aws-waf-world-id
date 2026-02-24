const express = require('express');
const path = require('path');
const products = require('./products');

const app = express();
const PORT = process.env.PORT || 3000;

// Escape HTML special characters to prevent XSS
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Security headers
app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
  next();
});

// Serve static files (CSS only now)
app.use(express.static(path.join(__dirname, '../public')));

// Health check endpoint
app.get('/health', (req, res) => {
  res.status(200).json({ status: 'healthy' });
});

// Format price as currency
function formatPrice(price) {
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: 0,
    maximumFractionDigits: 0,
  }).format(price);
}

// Generate product card HTML
function renderProductCard(product) {
  return `
    <div class="product-card">
      <div class="product-content">
        <span class="product-category">${escapeHtml(product.category)}</span>
        <h2 class="product-name">${escapeHtml(product.name)}</h2>
        <p class="product-description">${escapeHtml(product.description)}</p>
        <div class="product-price">${formatPrice(product.price)}</div>
      </div>
    </div>
  `;
}

// Generate pagination HTML
function renderPagination(currentPage, totalPages, totalProducts) {
  let paginationHtml = '';

  // Previous button
  if (currentPage > 1) {
    paginationHtml += `<a href="/?page=${currentPage - 1}" class="pagination-btn">Previous</a>`;
  } else {
    paginationHtml += `<span class="pagination-btn disabled">Previous</span>`;
  }

  // Page numbers
  for (let i = 1; i <= totalPages; i++) {
    if (i === currentPage) {
      paginationHtml += `<span class="pagination-btn active">${i}</span>`;
    } else {
      paginationHtml += `<a href="/?page=${i}" class="pagination-btn">${i}</a>`;
    }
  }

  // Next button
  if (currentPage < totalPages) {
    paginationHtml += `<a href="/?page=${currentPage + 1}" class="pagination-btn">Next</a>`;
  } else {
    paginationHtml += `<span class="pagination-btn disabled">Next</span>`;
  }

  paginationHtml += `<span class="page-info">${totalProducts} products</span>`;

  return paginationHtml;
}

// Generate full page HTML
function renderPage(productsHtml, paginationHtml, botActivity) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PC Parts Catalog</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <header>
    <div class="container">
      <h1>PC Parts Catalog</h1>
      <p>Quality components for your next build</p>
    </div>
  </header>

  <main class="container">
    <div class="products-grid">
      ${productsHtml}
    </div>

    <div class="pagination">
      ${paginationHtml}
    </div>
  </main>

  <footer>
    <div class="container">
      <p>&copy; 2024 PC Parts Catalog. All rights reserved.</p>
    </div>
  </footer>
</body>
</html>`;
}

// Main route - server-side rendered product listing
app.get('/', (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = 6;

  const startIndex = (page - 1) * limit;
  const endIndex = page * limit;

  const paginatedProducts = products.slice(startIndex, endIndex);
  const totalPages = Math.ceil(products.length / limit);

  // Redirect to page 1 if page is out of bounds
  if (page < 1 || (page > totalPages && totalPages > 0)) {
    return res.redirect('/?page=1');
  }

  // Check if WAF added bot-activity header (AWS WAF prefixes custom headers with 'x-amzn-waf-')
  const botActivity = req.headers['x-amzn-waf-bot-activity'] === 'true';

  const productsHtml = paginatedProducts.map(renderProductCard).join('');
  const paginationHtml = renderPagination(page, totalPages, products.length);
  const pageHtml = renderPage(productsHtml, paginationHtml, botActivity);

  res.send(pageHtml);
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

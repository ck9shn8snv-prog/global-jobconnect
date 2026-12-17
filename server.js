
require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const { v4: uuidv4 } = require("uuid");
const multer = require("multer");
const cloudinary = require("cloudinary").v2;
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 10000;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false
});

const plans = {
  starter: { name: "Starter", price: 0, limit: 10 },
  vip: { name: "VIP", price: 25, limit: 30 },
  premium: { name: "Premium", price: 50, limit: 100 },
  enterprise: { name: "Enterprise", price: 70, limit: -1 }
};

const COMMISSION_RATE = 0.10;

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

app.use(helmet());
app.use(cors({
  origin: process.env.APP_URL || true,
  credentials: false
}));
app.use(express.json({
  limit: "1mb",
  verify: (req, res, buf) => {
    if (req.originalUrl === "/api/paystack/webhook") {
      req.rawBody = buf;
    }
  }
}));
app.use(express.static("public"));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (!["image/jpeg", "image/png", "image/webp"].includes(file.mimetype)) {
      return cb(new Error("Only JPG, PNG and WEBP images are allowed."));
    }
    cb(null, true);
  }
});

function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer /, "");
  if (!token) return res.status(401).json({ error: "Please log in." });

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Your session has expired. Please log in again." });
  }
}

function admin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Admin access required." });
  }
  next();
}

function makeToken(user) {
  return jwt.sign({
    id: user.id,
    role: user.role
  }, process.env.JWT_SECRET, { expiresIn: "7d" });
}

function money(value) {
  return Number(Number(value).toFixed(2));
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      phone TEXT,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'buyer',
      plan TEXT NOT NULL DEFAULT 'starter',
      plan_expires_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS products (
      id UUID PRIMARY KEY,
      seller_id UUID REFERENCES users(id),
      name TEXT NOT NULL,
      description TEXT DEFAULT '',
      category TEXT DEFAULT 'Other',
      price NUMERIC(12,2) NOT NULL,
      stock INTEGER NOT NULL DEFAULT 1,
      image_url TEXT DEFAULT '',
      active BOOLEAN DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS orders (
      id UUID PRIMARY KEY,
      buyer_id UUID REFERENCES users(id),
      reference TEXT UNIQUE NOT NULL,
      total NUMERIC(12,2) NOT NULL,
      currency TEXT NOT NULL DEFAULT 'GHS',
      payment_status TEXT NOT NULL DEFAULT 'pending',
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS order_items (
      id UUID PRIMARY KEY,
      order_id UUID REFERENCES orders(id),
      product_id UUID REFERENCES products(id),
      seller_id UUID REFERENCES users(id),
      product_name TEXT NOT NULL,
      quantity INTEGER NOT NULL,
      unit_price NUMERIC(12,2) NOT NULL,
      commission NUMERIC(12,2) NOT NULL,
      seller_net NUMERIC(12,2) NOT NULL
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id UUID PRIMARY KEY,
      user_id UUID REFERENCES users(id),
      order_id UUID REFERENCES orders(id),
      reference TEXT UNIQUE NOT NULL,
      amount NUMERIC(12,2) NOT NULL,
      currency TEXT NOT NULL DEFAULT 'GHS',
      status TEXT NOT NULL DEFAULT 'pending',
      purpose TEXT NOT NULL DEFAULT 'order',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS seller_balances (
      seller_id UUID PRIMARY KEY REFERENCES users(id),
      pending NUMERIC(12,2) NOT NULL DEFAULT 0,
      available NUMERIC(12,2) NOT NULL DEFAULT 0,
      paid NUMERIC(12,2) NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS payouts (
      id UUID PRIMARY KEY,
      seller_id UUID REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      status TEXT NOT NULL DEFAULT 'requested',
      payment_note TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  console.log("Global JobConnect database ready.");
}

async function paystackRequest(path, body) {
  if (!process.env.PAYSTACK_SECRET_KEY) {
    throw new Error("Paystack is not configured.");
  }

  const response = await fetch("https://api.paystack.co" + path, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body)
  });

  const result = await response.json();

  if (!response.ok || !result.status) {
    throw new Error(result.message || "Paystack request failed.");
  }

  return result.data;
}

async function verifyPaystack(reference) {
  const response = await fetch(
    "https://api.paystack.co/transaction/verify/" + encodeURIComponent(reference),
    {
      headers: {
        Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`
      }
    }
  );

  const result = await response.json();

  if (!response.ok || !result.status) {
    throw new Error(result.message || "Payment verification failed.");
  }

  return result.data;
}

async function completeOrderPayment(reference, payment) {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const txResult = await client.query(
      "SELECT * FROM transactions WHERE reference=$1 FOR UPDATE",
      [reference]
    );

    if (!txResult.rowCount) throw new Error("Transaction not found.");

    const tx = txResult.rows[0];

    if (tx.status === "success") {
      await client.query("COMMIT");
      return;
    }

    if (
      payment.status !== "success" ||
      payment.currency !== tx.currency ||
      Number(payment.amount) !== Math.round(Number(tx.amount) * 100)
    ) {
      throw new Error("Payment details do not match our records.");
    }

    if (tx.purpose === "subscription") {
      const plan = payment.metadata && payment.metadata.plan;
      const userId = payment.metadata && payment.metadata.user_id;

      if (!plans[plan] || !userId || userId !== tx.user_id) {
        throw new Error("Subscription information is invalid.");
      }

      await client.query(
        `UPDATE users
         SET plan=$1, plan_expires_at=NOW() + INTERVAL '30 days'
         WHERE id=$2`,
        [plan, tx.user_id]
      );

      await client.query(
        "UPDATE transactions SET status='success' WHERE reference=$1",
        [reference]
      );

      await client.query("COMMIT");
      return;
    }

    const orderResult = await client.query(
      "SELECT * FROM orders WHERE id=$1 FOR UPDATE",
      [tx.order_id]
    );

    if (!orderResult.rowCount) throw new Error("Order not found.");

    const order = orderResult.rows[0];

    if (order.payment_status === "paid") {
      await client.query("UPDATE transactions SET status='success' WHERE reference=$1", [reference]);
      await client.query("COMMIT");
      return;
    }

    const items = await client.query(
      "SELECT * FROM order_items WHERE order_id=$1",
      [order.id]
    );

    for (const item of items.rows) {
      const stock = await client.query(
        `UPDATE products
         SET stock=stock-$1
         WHERE id=$2 AND active=TRUE AND stock >= $1
         RETURNING id`,
        [item.quantity, item.product_id]
      );

      if (!stock.rowCount) {
        await client.query(
          "UPDATE orders SET payment_status='paid_review', status='review' WHERE id=$1",
          [order.id]
        );
        await client.query(
          "UPDATE transactions SET status='success' WHERE reference=$1",
          [reference]
        );
        await client.query("COMMIT");
        return;
      }

      await client.query(
        `INSERT INTO seller_balances (seller_id, pending)
         VALUES ($1,$2)
         ON CONFLICT (seller_id)
         DO UPDATE SET pending=seller_balances.pending + EXCLUDED.pending`,
        [item.seller_id, item.seller_net]
      );
    }

    await client.query(
      "UPDATE orders SET payment_status='paid', status='processing' WHERE id=$1",
      [order.id]
    );

    await client.query(
      "UPDATE transactions SET status='success' WHERE reference=$1",
      [reference]
    );

    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

// Health check
app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ success: true, name: "Global JobConnect", database: "connected" });
  } catch {
    res.status(500).json({ success: false, database: "disconnected" });
  }
});

// Register
app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, phone, password, role } = req.body;

    if (!name || !email || !password || password.length < 8) {
      return res.status(400).json({ error: "Enter your name, email and a password of at least 8 characters." });
    }

    if (!["buyer", "seller"].includes(role || "buyer")) {
      return res.status(400).json({ error: "Invalid account type." });
    }

    const id = uuidv4();
    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users (id,name,email,phone,password_hash,role)
       VALUES ($1,$2,$3,$4,$5,$6)
       RETURNING id,name,email,phone,role,plan`,
      [id, name.trim(), email.toLowerCase().trim(), phone || null, hash, role || "buyer"]
    );

    const user = result.rows[0];

    if (user.role === "seller") {
      await pool.query(
        "INSERT INTO seller_balances (seller_id) VALUES ($1) ON CONFLICT DO NOTHING",
        [user.id]
      );
    }

    res.status(201).json({ success: true, user, token: makeToken(user) });
  } catch (error) {
    res.status(400).json({ error: error.code === "23505" ? "That email is already registered." : "Registration failed." });
  }
});

// Login
app.post("/api/auth/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").toLowerCase().trim();
    const result = await pool.query("SELECT * FROM users WHERE email=$1", [email]);

    if (!result.rowCount || !(await bcrypt.compare(req.body.password || "", result.rows[0].password_hash))) {
      return res.status(401).json({ error: "Incorrect email or password." });
    }

    const user = result.rows[0];
    res.json({
      success: true,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        plan: user.plan
      },
      token: makeToken(user)
    });
  } catch {
    res.status(500).json({ error: "Login failed." });
  }
});

// Current account
app.get("/api/account", auth, async (req, res) => {
  const result = await pool.query(
    `SELECT id,name,email,phone,role,plan,plan_expires_at,created_at
     FROM users WHERE id=$1`,
    [req.user.id]
  );
  res.json(result.rows[0] || null);
});

// Public products
app.get("/api/products", async (req, res) => {
  const search = `%${String(req.query.search || "").slice(0,80)}%`;
  const category = req.query.category;

  const result = await pool.query(
    `SELECT p.id,p.name,p.description,p.category,p.price,p.stock,p.image_url,
            u.name AS seller_name
     FROM products p
     JOIN users u ON u.id=p.seller_id
     WHERE p.active=TRUE AND p.stock>0
       AND (p.name ILIKE $1 OR p.description ILIKE $1)
       AND ($2::text IS NULL OR p.category=$2)
     ORDER BY p.created_at DESC LIMIT 100`,
    [search, category || null]
  );

  res.json(result.rows);
});

// Seller creates a product
app.post("/api/products", auth, async (req, res) => {
  try {
    if (req.user.role !== "seller") return res.status(403).json({ error: "Seller account required." });

    const { name, description, category, price, stock, image_url } = req.body;
    const p = Number(price);
    const qty = Number(stock);

    if (!name || !Number.isFinite(p) || p <= 0 || !Number.isInteger(qty) || qty < 0) {
      return res.status(400).json({ error: "Enter a product name, valid price and stock quantity." });
    }

    const account = await pool.query("SELECT plan FROM users WHERE id=$1", [req.user.id]);
    const plan = plans[account.rows[0].plan] || plans.starter;

    const count = await pool.query(
      "SELECT COUNT(*) FROM products WHERE seller_id=$1 AND active=TRUE",
      [req.user.id]
    );

    if (plan.limit !== -1 && Number(count.rows[0].count) >= plan.limit) {
      return res.status(403).json({ error: "Your plan product limit has been reached. Upgrade your seller plan." });
    }

    const result = await pool.query(
      `INSERT INTO products
       (id,seller_id,name,description,category,price,stock,image_url)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       RETURNING *`,
      [uuidv4(), req.user.id, name.trim(), description || "", category || "Other", p, qty, image_url || ""]
    );

    res.status(201).json({ success: true, product: result.rows[0] });
  } catch {
    res.status(500).json({ error: "Could not create product." });
  }
});

// Seller edits own product
app.put("/api/products/:id", auth, async (req, res) => {
  const { name, description, category, price, stock, image_url, active } = req.body;

  const result = await pool.query(
    `UPDATE products
     SET name=COALESCE($1,name),
         description=COALESCE($2,description),
         category=COALESCE($3,category),
         price=COALESCE($4,price),
         stock=COALESCE($5,stock),
         image_url=COALESCE($6,image_url),
         active=COALESCE($7,active)
     WHERE id=$8 AND seller_id=$9
     RETURNING *`,
    [
      name || null, description ?? null, category || null,
      price === undefined ? null : Number(price),
      stock === undefined ? null : Number(stock),
      image_url ?? null,
      active === undefined ? null : Boolean(active),
      req.params.id, req.user.id
    ]
  );

  if (!result.rowCount) return res.status(404).json({ error: "Product not found." });
  res.json({ success: true, product: result.rows[0] });
});

// Product image upload
app.post("/api/uploads/product-image", auth, upload.single("image"), async (req, res) => {
  try {
    if (req.user.role !== "seller") return res.status(403).json({ error: "Seller account required." });
    if (!req.file) return res.status(400).json({ error: "Choose an image first." });

    if (!process.env.CLOUDINARY_CLOUD_NAME || !process.env.CLOUDINARY_API_KEY || !process.env.CLOUDINARY_API_SECRET) {
      return res.status(503).json({ error: "Image storage is not configured yet." });
    }

    const result = await new Promise((resolve, reject) => {
      const stream = cloudinary.uploader.upload_stream(
        { folder: "global-jobconnect/products", resource_type: "image" },
        (error, uploaded) => error ? reject(error) : resolve(uploaded)
      );
      stream.end(req.file.buffer);
    });

    res.json({ success: true, image_url: result.secure_url });
  } catch {
    res.status(500).json({ error: "Image upload failed." });
  }
});

// Start Paystack order checkout
app.post("/api/orders/checkout", auth, async (req, res) => {
  const client = await pool.connect();

  try {
    const items = req.body.items;

    if (!Array.isArray(items) || !items.length || items.length > 30) {
      return res.status(400).json({ error: "Your cart is empty or invalid." });
    }

    await client.query("BEGIN");

    let total = 0;
    const prepared = [];

    for (const item of items) {
      const product = await client.query(
        "SELECT * FROM products WHERE id=$1 AND active=TRUE FOR SHARE",
        [item.product_id]
      );

      if (!product.rowCount) throw new Error("A product is unavailable.");

      const p = product.rows[0];
      const quantity = Number(item.quantity);

      if (!Number.isInteger(quantity) || quantity < 1 || p.stock < quantity) {
        throw new Error("There is not enough stock for " + p.name + ".");
      }

      if (p.seller_id === req.user.id) throw new Error("You cannot purchase your own product.");

      const lineTotal = money(Number(p.price) * quantity);
      const commission = money(lineTotal * COMMISSION_RATE);
      const sellerNet = money(lineTotal - commission);

      total += lineTotal;
      prepared.push({ p, quantity, commission, sellerNet });
    }

    total = money(total);
    const orderId = uuidv4();
    const reference = "GJC-" + uuidv4().replace(/-/g, "").slice(0,20).toUpperCase();

    await client.query(
      "INSERT INTO orders (id,buyer_id,reference,total) VALUES ($1,$2,$3,$4)",
      [orderId, req.user.id, reference, total]
    );

    for (const item of prepared) {
      await client.query(
        `INSERT INTO order_items
         (id,order_id,product_id,seller_id,product_name,quantity,unit_price,commission,seller_net)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [
          uuidv4(), orderId, item.p.id, item.p.seller_id,
          item.p.name, item.quantity, item.p.price,
          item.commission, item.sellerNet
        ]
      );
    }

    await client.query(
      `INSERT INTO transactions (id,user_id,order_id,reference,amount)
       VALUES ($1,$2,$3,$4,$5)`,
      [uuidv4(), req.user.id, orderId, reference, total]
    );

    await client.query("COMMIT");

    const payment = await paystackRequest("/transaction/initialize", {
      email: (await pool.query("SELECT email FROM users WHERE id=$1", [req.user.id])).rows[0].email,
      amount: Math.round(total * 100),
      currency: "GHS",
      reference,
      callback_url: `${process.env.APP_URL}/payment-return.html`,
      metadata: { order_id: orderId, user_id: req.user.id }
    });

    res.json({
      success: true,
      authorization_url: payment.authorization_url,
      reference,
      order_id: orderId
    });
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    res.status(400).json({ error: error.message || "Checkout could not start." });
  } finally {
    client.release();
  }
});

// Verify payment after Paystack returns
app.post("/api/payments/verify", auth, async (req, res) => {
  try {
    const reference = String(req.body.reference || "");
    if (!reference) return res.status(400).json({ error: "Payment reference is missing." });

    const tx = await pool.query(
      "SELECT * FROM transactions WHERE reference=$1 AND user_id=$2",
      [reference, req.user.id]
    );

    if (!tx.rowCount) return res.status(404).json({ error: "Payment record not found." });

    const payment = await verifyPaystack(reference);
    await completeOrderPayment(reference, payment);

    const updated = await pool.query(
      "SELECT status,payment_status FROM orders WHERE reference=$1",
      [reference]
    );

    res.json({
      success: true,
      payment_status: payment.status,
      order: updated.rows[0] || null
    });
  } catch (error) {
    res.status(400).json({ error: error.message || "Payment verification failed." });
  }
});

// Paystack webhook
app.post("/api/paystack/webhook", async (req, res) => {
  try {
    const signature = req.headers["x-paystack-signature"];
    const secret = process.env.PAYSTACK_SECRET_KEY;

    if (!signature || !secret || !req.rawBody) return res.sendStatus(400);

    const expected = crypto
      .createHmac("sha512", secret)
      .update(req.rawBody)
      .digest("hex");

    const a = Buffer.from(signature);
    const b = Buffer.from(expected);

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.sendStatus(401);
    }

    const event = req.body;

    if (event.event === "charge.success" && event.data && event.data.reference) {
      const reference = event.data.reference;
      const tx = await pool.query(
        "SELECT reference FROM transactions WHERE reference=$1",
        [reference]
      );

      if (tx.rowCount) {
        const payment = await verifyPaystack(reference);
        await completeOrderPayment(reference, payment);
      }
    }

    res.sendStatus(200);
  } catch (error) {
    console.error("Webhook error:", error.message);
    res.sendStatus(500);
  }
});

// Seller dashboard
app.get("/api/seller/dashboard", auth, async (req, res) => {
  if (req.user.role !== "seller") return res.status(403).json({ error: "Seller account required." });

  const [balance, products, sales] = await Promise.all([
    pool.query("SELECT * FROM seller_balances WHERE seller_id=$1", [req.user.id]),
    pool.query("SELECT * FROM products WHERE seller_id=$1 ORDER BY created_at DESC", [req.user.id]),
    pool.query(
      `SELECT o.id,o.status,o.payment_status,o.created_at,
              oi.product_name,oi.quantity,oi.seller_net
       FROM order_items oi JOIN orders o ON o.id=oi.order_id
       WHERE oi.seller_id=$1 ORDER BY o.created_at DESC`,
      [req.user.id]
    )
  ]);

  res.json({
    balance: balance.rows[0] || { pending: 0, available: 0, paid: 0 },
    products: products.rows,
    sales: sales.rows
  });
});

// Buyer order history
app.get("/api/orders/my", auth, async (req, res) => {
  const result = await pool.query(
    `SELECT o.*, json_agg(json_build_object(
       'product_name',oi.product_name,
       'quantity',oi.quantity,
       'unit_price',oi.unit_price
     )) AS items
     FROM orders o
     LEFT JOIN order_items oi ON oi.order_id=o.id
     WHERE o.buyer_id=$1
     GROUP BY o.id ORDER BY o.created_at DESC`,
    [req.user.id]
  );

  res.json(result.rows);
});

// Seller requests payout
app.post("/api/seller/payouts", auth, async (req, res) => {
  const amount = money(Number(req.body.amount));

  if (req.user.role !== "seller" || !Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({ error: "Invalid payout request." });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const balance = await client.query(
      "SELECT * FROM seller_balances WHERE seller_id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (!balance.rowCount || Number(balance.rows[0].available) < amount) {
      throw new Error("Insufficient available balance.");
    }

    await client.query(
      "UPDATE seller_balances SET available=available-$1 WHERE seller_id=$2",
      [amount, req.user.id]
    );

    await client.query(
      "INSERT INTO payouts (id,seller_id,amount) VALUES ($1,$2,$3)",
      [uuidv4(), req.user.id, amount]
    );

    await client.query("COMMIT");
    res.json({ success: true, message: "Payout request submitted." });
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: error.message });
  } finally {
    client.release();
  }
});

// Seller subscriptions
app.post("/api/subscriptions/checkout", auth, async (req, res) => {
  try {
    if (req.user.role !== "seller") return res.status(403).json({ error: "Seller account required." });

    const plan = req.body.plan;
    const selected = plans[plan];

    if (!selected || plan === "starter") {
      return res.status(400).json({ error: "Choose a paid seller plan." });
    }

    const user = await pool.query("SELECT email FROM users WHERE id=$1", [req.user.id]);
    const reference = "GJCS-" + uuidv4().replace(/-/g, "").slice(0,20).toUpperCase();

    await pool.query(
      `INSERT INTO transactions (id,user_id,reference,amount,purpose)
       VALUES ($1,$2,$3,$4,'subscription')`,
      [uuidv4(), req.user.id, reference, selected.price]
    );

    const payment = await paystackRequest("/transaction/initialize", {
      email: user.rows[0].email,
      amount: Math.round(selected.price * 100),
      currency: "GHS",
      reference,
      callback_url: `${process.env.APP_URL}/payment-return.html`,
      metadata: { plan, user_id: req.user.id }
    });

    res.json({ success: true, authorization_url: payment.authorization_url, reference });
  } catch (error) {
    res.status(400).json({ error: error.message || "Subscription checkout failed." });
  }
});

// Admin setup: use once, then remove ADMIN_SETUP_TOKEN from Render
app.post("/api/admin/setup", async (req, res) => {
  try {
    if (!process.env.ADMIN_SETUP_TOKEN || req.body.setup_token !== process.env.ADMIN_SETUP_TOKEN) {
      return res.status(403).json({ error: "Invalid admin setup authorization." });
    }

    const { name, email, password } = req.body;

    if (!name || !email || !password || password.length < 12) {
      return res.status(400).json({ error: "Provide name, email and a password of at least 12 characters." });
    }

    const existing = await pool.query("SELECT id FROM users WHERE role='admin' LIMIT 1");
    if (existing.rowCount) return res.status(409).json({ error: "An admin account already exists." });

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users (id,name,email,password_hash,role)
       VALUES ($1,$2,$3,$4,'admin')
       RETURNING id,name,email,role`,
      [uuidv4(), name, email.toLowerCase().trim(), hash]
    );

    res.status(201).json({ success: true, user: result.rows[0] });
  } catch {
    res.status(400).json({ error: "Admin setup failed. Check whether the email is already registered." });
  }
});

// Admin overview
app.get("/api/admin/overview", auth, admin, async (req, res) => {
  const [users, products, orders, payouts] = await Promise.all([
    pool.query("SELECT COUNT(*) FROM users"),
    pool.query("SELECT COUNT(*) FROM products WHERE active=TRUE"),
    pool.query("SELECT COUNT(*) FROM orders"),
    pool.query("SELECT COUNT(*) FROM payouts WHERE status='requested'")
  ]);

  res.json({
    users: Number(users.rows[0].count),
    products: Number(products.rows[0].count),
    orders: Number(orders.rows[0].count),
    pending_payouts: Number(payouts.rows[0].count)
  });
});

// Admin order list
app.get("/api/admin/orders", auth, admin, async (req, res) => {
  const result = await pool.query(
    `SELECT o.*,u.name AS buyer_name,u.email AS buyer_email
     FROM orders o JOIN users u ON u.id=o.buyer_id
     ORDER BY o.created_at DESC LIMIT 200`
  );
  res.json(result.rows);
});

// Admin completes fulfilled order and releases seller earnings
app.post("/api/admin/orders/:id/complete", auth, admin, async (req, res) => {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const order = await client.query(
      "SELECT * FROM orders WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    if (!order.rowCount || order.rows[0].payment_status !== "paid") {
      throw new Error("Paid order not found.");
    }

    if (order.rows[0].status === "completed") {
      throw new Error("Order is already completed.");
    }

    const items = await client.query(
      "SELECT seller_id,seller_net FROM order_items WHERE order_id=$1",
      [req.params.id]
    );

    for (const item of items.rows) {
      await client.query(
        `UPDATE seller_balances
         SET pending=GREATEST(0,pending-$1), available=available+$1
         WHERE seller_id=$2`,
        [item.seller_net, item.seller_id]
      );
    }

    await client.query(
      "UPDATE orders SET status='completed' WHERE id=$1",
      [req.params.id]
    );

    await client.query("COMMIT");
    res.json({ success: true });
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: error.message });
  } finally {
    client.release();
  }
});

// Admin payout list
app.get("/api/admin/payouts", auth, admin, async (req, res) => {
  const result = await pool.query(
    `SELECT p.*,u.name AS seller_name,u.email
     FROM payouts p JOIN users u ON u.id=p.seller_id
     ORDER BY p.created_at DESC`
  );
  res.json(result.rows);
});

// Admin marks a payout as paid or rejected
app.post("/api/admin/payouts/:id/resolve", auth, admin, async (req, res) => {
  const { decision, payment_note } = req.body;
  if (!["paid", "rejected"].includes(decision)) {
    return res.status(400).json({ error: "Choose paid or rejected." });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      "SELECT * FROM payouts WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    if (!result.rowCount || result.rows[0].status !== "requested") {
      throw new Error("Payout request not found or already resolved.");
    }

    const payout = result.rows[0];

    if (decision === "paid") {
      await client.query(
        "UPDATE seller_balances SET paid=paid+$1 WHERE seller_id=$2",
        [payout.amount, payout.seller_id]
      );
    } else {
      await client.query(
        "UPDATE seller_balances SET available=available+$1 WHERE seller_id=$2",
        [payout.amount, payout.seller_id]
      );
    }

    await client.query(
      "UPDATE payouts SET status=$1,payment_note=$2 WHERE id=$3",
      [decision, payment_note || "", payout.id]
    );

    await client.query("COMMIT");
    res.json({ success: true });
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: error.message });
  } finally {
    client.release();
  }
});

// Prevent accidental server crash from upload errors
app.use((err, req, res, next) => {
  console.error(err.message);
  res.status(400).json({ error: err.message || "Request failed." });
});

async function start() {
  if (!process.env.DATABASE_URL || !process.env.JWT_SECRET) {
    throw new Error("DATABASE_URL and JWT_SECRET must be configured.");
  }

  await initializeDatabase();

  app.listen(PORT, () => {
    console.log(`Global JobConnect running on port ${PORT}`);
  });
}

start().catch(error => {
  console.error("Startup failed:", error.message);
  process.exit(1);
});


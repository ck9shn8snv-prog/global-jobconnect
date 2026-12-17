
require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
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
    : false,
  max: 10
});

const PLANS = {
  starter: { name: "Starter", price: 0, limit: 10 },
  vip: { name: "VIP", price: 25, limit: 30 },
  premium: { name: "Premium", price: 50, limit: 100 },
  enterprise: { name: "Enterprise", price: 70, limit: -1 }
};

const COMMISSION_RATE = 0.10;
const CURRENCY = "GHS";

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

app.use(helmet());

app.use(cors({
  origin: process.env.APP_URL || false
}));

app.use(express.json({
  limit: "1mb",
  verify: (req, res, buffer) => {
    if (req.originalUrl === "/api/paystack/webhook") {
      req.rawBody = buffer;
    }
  }
}));

app.use(express.static("public"));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many attempts. Please try again later." }
});

const paymentLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ["image/jpeg", "image/png", "image/webp"];
    if (!allowed.includes(file.mimetype)) {
      return cb(new Error("Only JPG, PNG and WEBP images are allowed."));
    }
    cb(null, true);
  }
});

function money(value) {
  return Math.round((Number(value) + Number.EPSILON) * 100) / 100;
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || ""));
}

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) {
    return res.status(401).json({ error: "Please log in." });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      error: "Your session has expired. Please log in again."
    });
  }
}

function admin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Admin access required." });
  }
  next();
}

function seller(req, res, next) {
  if (req.user.role !== "seller") {
    return res.status(403).json({ error: "Seller account required." });
  }
  next();
}

function makeToken(user) {
  return jwt.sign(
    { id: user.id, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function newReference(prefix = "GJC") {
  return prefix + "-" +
    crypto.randomBytes(12).toString("hex").toUpperCase();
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
      metadata JSONB NOT NULL DEFAULT '{}',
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

    CREATE TABLE IF NOT EXISTS refunds (
      id UUID PRIMARY KEY,
      order_id UUID REFERENCES orders(id),
      admin_id UUID REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      refund_reference TEXT NOT NULL,
      note TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE transactions
      ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}';

    ALTER TABLE orders
      ADD COLUMN IF NOT EXISTS refund_status TEXT NOT NULL DEFAULT 'none';

    CREATE INDEX IF NOT EXISTS products_seller_idx
      ON products(seller_id);

    CREATE INDEX IF NOT EXISTS orders_buyer_idx
      ON orders(buyer_id);

    CREATE INDEX IF NOT EXISTS order_items_order_idx
      ON order_items(order_id);

    CREATE INDEX IF NOT EXISTS order_items_seller_idx
      ON order_items(seller_id);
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
      Authorization: "Bearer " + process.env.PAYSTACK_SECRET_KEY,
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
  if (!process.env.PAYSTACK_SECRET_KEY) {
    throw new Error("Paystack is not configured.");
  }

  const response = await fetch(
    "https://api.paystack.co/transaction/verify/" +
      encodeURIComponent(reference),
    {
      headers: {
        Authorization: "Bearer " + process.env.PAYSTACK_SECRET_KEY
      }
    }
  );

  const result = await response.json();

  if (!response.ok || !result.status) {
    throw new Error(result.message || "Payment verification failed.");
  }

  return result.data;
}

/*
  Payment completion is idempotent.

  The order is locked first. All products are then locked and checked.
  Stock is deducted only after every product passes validation.
  If any item is unavailable, no stock is deducted and the order
  is sent to admin review.
*/
async function completePayment(reference, payment) {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const txResult = await client.query(
      "SELECT * FROM transactions WHERE reference=$1 FOR UPDATE",
      [reference]
    );

    if (!txResult.rowCount) {
      throw new Error("Transaction not found.");
    }

    const tx = txResult.rows[0];

    if (tx.status === "success") {
      await client.query("COMMIT");
      return { already_processed: true };
    }

    if (
      payment.reference !== reference ||
      payment.status !== "success" ||
      payment.currency !== tx.currency ||
      Number(payment.amount) !== Math.round(Number(tx.amount) * 100)
    ) {
      throw new Error("Payment details do not match our records.");
    }

    if (tx.purpose === "subscription") {
      const metadata = tx.metadata || {};
      const plan = metadata.plan;

      if (
        !PLANS[plan] ||
        plan === "starter" ||
        metadata.user_id !== tx.user_id
      ) {
        throw new Error("Subscription information is invalid.");
      }

      await client.query(
        `UPDATE users
         SET plan=$1,
             plan_expires_at=GREATEST(
               COALESCE(plan_expires_at,NOW()),NOW()
             ) + INTERVAL '30 days'
         WHERE id=$2`,
        [plan, tx.user_id]
      );

      await client.query(
        "UPDATE transactions SET status='success' WHERE id=$1",
        [tx.id]
      );

      await client.query("COMMIT");
      return { subscription: true };
    }

    if (tx.purpose !== "order" || !tx.order_id) {
      throw new Error("Unsupported payment type.");
    }

    const orderResult = await client.query(
      "SELECT * FROM orders WHERE id=$1 FOR UPDATE",
      [tx.order_id]
    );

    if (!orderResult.rowCount) {
      throw new Error("Order not found.");
    }

    const order = orderResult.rows[0];

    if (order.buyer_id !== tx.user_id) {
      throw new Error("Order ownership check failed.");
    }

    if (order.payment_status === "paid") {
      await client.query(
        "UPDATE transactions SET status='success' WHERE id=$1",
        [tx.id]
      );
      await client.query("COMMIT");
      return { already_processed: true };
    }

    const itemsResult = await client.query(
      `SELECT * FROM order_items
       WHERE order_id=$1
       ORDER BY product_id`,
      [order.id]
    );

    const items = itemsResult.rows;

    if (!items.length) {
      throw new Error("Order has no items.");
    }

    let stockAvailable = true;

    for (const item of items) {
      const productResult = await client.query(
        "SELECT id,stock,active FROM products WHERE id=$1 FOR UPDATE",
        [item.product_id]
      );

      if (
        !productResult.rowCount ||
        !productResult.rows[0].active ||
        Number(productResult.rows[0].stock) < Number(item.quantity)
      ) {
        stockAvailable = false;
        break;
      }
    }

    if (!stockAvailable) {
      await client.query(
        `UPDATE orders
         SET payment_status='paid_review',
             status='review'
         WHERE id=$1`,
        [order.id]
      );

      await client.query(
        "UPDATE transactions SET status='success' WHERE id=$1",
        [tx.id]
      );

      await client.query("COMMIT");

      return {
        paid: true,
        review_required: true,
        message: "Payment received. Stock needs admin review and refund handling."
      };
    }

    // All stock has passed validation. Now deduct every item.
    for (const item of items) {
      const update = await client.query(
        `UPDATE products
         SET stock=stock-$1
         WHERE id=$2 AND stock >= $1`,
        [item.quantity, item.product_id]
      );

      if (update.rowCount !== 1) {
        throw new Error("Stock changed during payment processing.");
      }
    }

    // Add seller earnings to pending balances.
    for (const item of items) {
      await client.query(
        `INSERT INTO seller_balances (seller_id,pending)
         VALUES ($1,$2)
         ON CONFLICT (seller_id)
         DO UPDATE SET pending =
           seller_balances.pending + EXCLUDED.pending`,
        [item.seller_id, item.seller_net]
      );
    }

    await client.query(
      `UPDATE orders
       SET payment_status='paid',status='processing'
       WHERE id=$1`,
      [order.id]
    );

    await client.query(
      "UPDATE transactions SET status='success' WHERE id=$1",
      [tx.id]
    );

    await client.query("COMMIT");

    return { paid: true, review_required: false };
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

// HEALTH
app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      success: true,
      name: "Global JobConnect",
      database: "connected"
    });
  } catch {
    res.status(500).json({
      success: false,
      database: "disconnected"
    });
  }
});

// REGISTER
app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").toLowerCase().trim();
    const password = String(req.body.password || "");
    const phone = String(req.body.phone || "").trim();
    const role = req.body.role || "buyer";

    if (!name || !validEmail(email) || password.length < 8) {
      return res.status(400).json({
        error: "Enter your name, valid email and password of at least 8 characters."
      });
    }

    if (!["buyer", "seller"].includes(role)) {
      return res.status(400).json({ error: "Invalid account type." });
    }

    const id = uuidv4();
    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users
       (id,name,email,phone,password_hash,role)
       VALUES ($1,$2,$3,$4,$5,$6)
       RETURNING id,name,email,phone,role,plan`,
      [id, name, email, phone || null, hash, role]
    );

    const user = result.rows[0];

    if (role === "seller") {
      await pool.query(
        `INSERT INTO seller_balances (seller_id)
         VALUES ($1) ON CONFLICT DO NOTHING`,
        [id]
      );
    }

    res.status(201).json({
      success: true,
      user,
      token: makeToken(user)
    });
  } catch (error) {
    res.status(400).json({
      error: error.code === "23505"
        ? "That email is already registered."
        : "Registration failed."
    });
  }
});

// LOGIN
app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || "").toLowerCase().trim();
    const password = String(req.body.password || "");

    const result = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );

    if (
      !result.rowCount ||
      !(await bcrypt.compare(password, result.rows[0].password_hash))
    ) {
      return res.status(401).json({
        error: "Incorrect email or password."
      });
    }

    const user = result.rows[0];

    res.json({
      success: true,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        role: user.role,
        plan: user.plan
      },
      token: makeToken(user)
    });
  } catch {
    res.status(500).json({ error: "Login failed." });
  }
});

// ACCOUNT
app.get("/api/account", auth, async (req, res) => {
  const result = await pool.query(
    `SELECT id,name,email,phone,role,plan,plan_expires_at,created_at
     FROM users WHERE id=$1`,
    [req.user.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({ error: "Account not found." });
  }

  res.json(result.rows[0]);
});

// PUBLIC PRODUCT LIST
app.get("/api/products", async (req, res) => {
  try {
    const search = "%" +
      String(req.query.search || "").slice(0, 80) + "%";
    const category = req.query.category
      ? String(req.query.category).slice(0, 60)
      : null;

    const result = await pool.query(
      `SELECT p.id,p.name,p.description,p.category,
              p.price,p.stock,p.image_url,u.name AS seller_name
       FROM products p
       JOIN users u ON u.id=p.seller_id
       WHERE p.active=TRUE AND p.stock>0
         AND (p.name ILIKE $1 OR p.description ILIKE $1)
         AND ($2::text IS NULL OR p.category=$2)
       ORDER BY p.created_at DESC
       LIMIT 100`,
      [search, category]
    );

    res.json(result.rows);
  } catch {
    res.status(500).json({ error: "Could not load products." });
  }
});

// CREATE PRODUCT
app.post("/api/products", auth, seller, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const description = String(req.body.description || "");
    const category = String(req.body.category || "Other");
    const price = Number(req.body.price);
    const stock = Number(req.body.stock);
    const imageUrl = String(req.body.image_url || "");

    if (
      !name ||
      name.length > 150 ||
      !Number.isFinite(price) ||
      price <= 0 ||
      !Number.isInteger(stock) ||
      stock < 0
    ) {
      return res.status(400).json({ error: "Invalid product details." });
    }

    const account = await pool.query(
      "SELECT plan,plan_expires_at FROM users WHERE id=$1",
      [req.user.id]
    );

    const currentPlan = account.rows[0].plan;
    const plan = PLANS[currentPlan] || PLANS.starter;

    const count = await pool.query(
      "SELECT COUNT(*) FROM products WHERE seller_id=$1 AND active=TRUE",
      [req.user.id]
    );

    if (
      plan.limit !== -1 &&
      Number(count.rows[0].count) >= plan.limit
    ) {
      return res.status(403).json({
        error: "Your plan product limit has been reached."
      });
    }

    const result = await pool.query(
      `INSERT INTO products
       (id,seller_id,name,description,category,price,stock,image_url)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       RETURNING *`,
      [
        uuidv4(), req.user.id, name, description,
        category, price, stock, imageUrl
      ]
    );

    res.status(201).json({
      success: true,
      product: result.rows[0]
    });
  } catch {
    res.status(500).json({ error: "Could not create product." });
  }
});

// EDIT PRODUCT
app.put("/api/products/:id", auth, seller, async (req, res) => {
  try {
    const { name, description, category, price, stock, image_url, active } = req.body;

    if (price !== undefined && (!Number.isFinite(Number(price)) || Number(price) <= 0)) {
      return res.status(400).json({ error: "Invalid price." });
    }

    if (stock !== undefined && (!Number.isInteger(Number(stock)) || Number(stock) < 0)) {
      return res.status(400).json({ error: "Invalid stock quantity." });
    }

    const result = await pool.query(
      `UPDATE products SET
        name=COALESCE($1,name),
        description=COALESCE($2,description),
        category=COALESCE($3,category),
        price=COALESCE($4,price),
        stock=COALESCE($5,stock),
        image_url=COALESCE($6,image_url),
        active=COALESCE($7,active)
       WHERE id=$8 AND seller_id=$9
       RETURNING *`,
      [
        name === undefined ? null : String(name).trim(),
        description === undefined ? null : String(description),
        category === undefined ? null : String(category),
        price === undefined ? null : Number(price),
        stock === undefined ? null : Number(stock),
        image_url === undefined ? null : String(image_url),
        active === undefined ? null : Boolean(active),
        req.params.id,
        req.user.id
      ]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "Product not found." });
    }

    res.json({ success: true, product: result.rows[0] });
  } catch {
    res.status(500).json({ error: "Could not update product." });
  }
});

// UPLOAD PRODUCT IMAGE
app.post(
  "/api/uploads/product-image",
  auth,
  seller,
  upload.single("image"),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({ error: "Choose an image first." });
      }

      if (
        !process.env.CLOUDINARY_CLOUD_NAME ||
        !process.env.CLOUDINARY_API_KEY ||
        !process.env.CLOUDINARY_API_SECRET
      ) {
        return res.status(503).json({
          error: "Image storage is not configured."
        });
      }

      const uploaded = await new Promise((resolve, reject) => {
        const stream = cloudinary.uploader.upload_stream(
          {
            folder: "global-jobconnect/products",
            resource_type: "image"
          },
          (error, result) => {
            if (error) reject(error);
            else resolve(result);
          }
        );

        stream.end(req.file.buffer);
      });

      res.json({
        success: true,
        image_url: uploaded.secure_url
      });
    } catch {
      res.status(500).json({ error: "Image upload failed." });
    }
  }
);

// START ORDER CHECKOUT
app.post(
  "/api/orders/checkout",
  auth,
  paymentLimiter,
  async (req, res) => {
    const client = await pool.connect();

    try {
      const items = req.body.items;

      if (!Array.isArray(items) || !items.length || items.length > 30) {
        return res.status(400).json({ error: "Your cart is empty or invalid." });
      }

      if (!process.env.APP_URL || !process.env.PAYSTACK_SECRET_KEY) {
        return res.status(503).json({ error: "Checkout is not configured." });
      }

      // Combine repeated product IDs in the cart.
      const quantities = new Map();

      for (const item of items) {
        const id = String(item.product_id || "");
        const quantity = Number(item.quantity);

        if (!id || !Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
          return res.status(400).json({ error: "Invalid cart item." });
        }

        quantities.set(id, (quantities.get(id) || 0) + quantity);
      }

      if (quantities.size > 30) {
        return res.status(400).json({ error: "Too many products." });
      }

      await client.query("BEGIN");

      const prepared = [];
      let total = 0;

      for (const [productId, quantity] of quantities.entries()) {
        const result = await client.query(
          `SELECT * FROM products
           WHERE id=$1 AND active=TRUE
           FOR SHARE`,
          [productId]
        );

        if (!result.rowCount) {
          throw new Error("A product is unavailable.");
        }

        const product = result.rows[0];

        if (product.seller_id === req.user.id) {
          throw new Error("You cannot purchase your own product.");
        }

        if (Number(product.stock) < quantity) {
          throw new Error("Not enough stock for " + product.name + ".");
        }

        const lineTotal = money(Number(product.price) * quantity);
        const commission = money(lineTotal * COMMISSION_RATE);
        const sellerNet = money(lineTotal - commission);

        total = money(total + lineTotal);

        prepared.push({
          product,
          quantity,
          commission,
          sellerNet
        });
      }

      const buyer = await client.query(
        "SELECT email FROM users WHERE id=$1",
        [req.user.id]
      );

      if (!buyer.rowCount) throw new Error("Buyer account not found.");

      const orderId = uuidv4();
      const reference = newReference("GJC");

      await client.query(
        `INSERT INTO orders
         (id,buyer_id,reference,total,currency)
         VALUES ($1,$2,$3,$4,$5)`,
        [orderId, req.user.id, reference, total, CURRENCY]
      );

      for (const item of prepared) {
        await client.query(
          `INSERT INTO order_items
           (id,order_id,product_id,seller_id,product_name,
            quantity,unit_price,commission,seller_net)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
          [
            uuidv4(),
            orderId,
            item.product.id,
            item.product.seller_id,
            item.product.name,
            item.quantity,
            item.product.price,
            item.commission,
            item.sellerNet
          ]
        );
      }

      await client.query(
        `INSERT INTO transactions
         (id,user_id,order_id,reference,amount,currency,purpose,metadata)
         VALUES ($1,$2,$3,$4,$5,$6,'order',$7)`,
        [
          uuidv4(),
          req.user.id,
          orderId,
          reference,
          total,
          CURRENCY,
          JSON.stringify({ order_id: orderId, user_id: req.user.id })
        ]
      );

      await client.query("COMMIT");

      // Stock is NOT deducted here. It is deducted only after
      // Paystack confirms successful payment.
      let payment;

      try {
        payment = await paystackRequest("/transaction/initialize", {
          email: buyer.rows[0].email,
          amount: Math.round(total * 100),
          currency: CURRENCY,
          reference,
          callback_url: process.env.APP_URL.replace(/\/$/, "") +
            "/payment-return.html",
          metadata: {
            order_id: orderId,
            user_id: req.user.id
          }
        });
      } catch (error) {
        await pool.query(
          "UPDATE orders SET status='payment_failed' WHERE id=$1 AND payment_status='pending'",
          [orderId]
        );
        await pool.query(
          "UPDATE transactions SET status='failed' WHERE reference=$1 AND status='pending'",
          [reference]
        );
        throw error;
      }

      res.json({
        success: true,
        authorization_url: payment.authorization_url,
        reference,
        order_id: orderId
      });
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      res.status(400).json({
        error: error.message || "Checkout could not start."
      });
    } finally {
      client.release();
    }
  }
);

// VERIFY PAYMENT
app.post(
  "/api/payments/verify",
  auth,
  paymentLimiter,
  async (req, res) => {
    try {
      const reference = String(req.body.reference || "");

      if (!reference) {
        return res.status(400).json({ error: "Payment reference is missing." });
      }

      const tx = await pool.query(
        `SELECT * FROM transactions
         WHERE reference=$1 AND user_id=$2`,
        [reference, req.user.id]
      );

      if (!tx.rowCount) {
        return res.status(404).json({ error: "Payment record not found." });
      }

      const payment = await verifyPaystack(reference);
      const result = await completePayment(reference, payment);

      const order = tx.rows[0].order_id
        ? await pool.query(
            `SELECT id,reference,status,payment_status,refund_status
             FROM orders WHERE id=$1`,
            [tx.rows[0].order_id]
          )
        : null;

      res.json({
        success: true,
        result,
        order: order && order.rowCount ? order.rows[0] : null
      });
    } catch (error) {
      res.status(400).json({
        error: error.message || "Payment verification failed."
      });
    }
  }
);

// PAYSTACK WEBHOOK
app.post("/api/paystack/webhook", async (req, res) => {
  try {
    const signature = req.headers["x-paystack-signature"];
    const secret = process.env.PAYSTACK_SECRET_KEY;

    if (!signature || !secret || !req.rawBody) {
      return res.sendStatus(400);
    }

    const expected = crypto
      .createHmac("sha512", secret)
      .update(req.rawBody)
      .digest("hex");

    const receivedBuffer = Buffer.from(String(signature));
    const expectedBuffer = Buffer.from(expected);

    if (
      receivedBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(receivedBuffer, expectedBuffer)
    ) {
      return res.sendStatus(401);
    }

    const event = req.body;

    if (
      event.event === "charge.success" &&
      event.data &&
      event.data.reference
    ) {
      const reference = event.data.reference;

      const tx = await pool.query(
        "SELECT reference FROM transactions WHERE reference=$1",
        [reference]
      );

      if (tx.rowCount) {
        const payment = await verifyPaystack(reference);
        await completePayment(reference, payment);
      }
    }

    return res.sendStatus(200);
  } catch (error) {
    console.error("Paystack webhook error:", error.message);
    return res.sendStatus(500);
  }
});

// BUYER ORDER HISTORY
app.get("/api/orders/my", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT o.*,
       COALESCE(
         json_agg(
           json_build_object(
             'product_name',oi.product_name,
             'quantity',oi.quantity,
             'unit_price',oi.unit_price
           )
         ) FILTER (WHERE oi.id IS NOT NULL),
         '[]'
       ) AS items
       FROM orders o
       LEFT JOIN order_items oi ON oi.order_id=o.id
       WHERE o.buyer_id=$1
       GROUP BY o.id
       ORDER BY o.created_at DESC`,
      [req.user.id]
    );

    res.json(result.rows);
  } catch {
    res.status(500).json({ error: "Could not load order history." });
  }
});

// SELLER DASHBOARD
app.get("/api/seller/dashboard", auth, seller, async (req, res) => {
  try {
    const [balance, products, sales, payouts] = await Promise.all([
      pool.query(
        "SELECT * FROM seller_balances WHERE seller_id=$1",
        [req.user.id]
      ),
      pool.query(
        `SELECT * FROM products
         WHERE seller_id=$1 ORDER BY created_at DESC`,
        [req.user.id]
      ),
      pool.query(
        `SELECT o.id,o.reference,o.status,o.payment_status,o.created_at,
                oi.product_name,oi.quantity,oi.unit_price,
                oi.commission,oi.seller_net
         FROM order_items oi
         JOIN orders o ON o.id=oi.order_id
         WHERE oi.seller_id=$1
         ORDER BY o.created_at DESC`,
        [req.user.id]
      ),
      pool.query(
        `SELECT * FROM payouts
         WHERE seller_id=$1 ORDER BY created_at DESC`,
        [req.user.id]
      )
    ]);

    res.json({
      balance: balance.rows[0] || {
        pending: 0,
        available: 0,
        paid: 0
      },
      products: products.rows,
      sales: sales.rows,
      payouts: payouts.rows,
      plans: PLANS
    });
  } catch {
    res.status(500).json({ error: "Could not load seller dashboard." });
  }
});

// REQUEST SELLER PAYOUT
app.post("/api/seller/payouts", auth, seller, async (req, res) => {
  const amount = money(Number(req.body.amount));

  if (!Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({ error: "Enter a valid payout amount." });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const balance = await client.query(
      "SELECT * FROM seller_balances WHERE seller_id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (
      !balance.rowCount ||
      Number(balance.rows[0].available) < amount
    ) {
      throw new Error("Insufficient available balance.");
    }

    await client.query(
      `UPDATE seller_balances
       SET available=available-$1
       WHERE seller_id=$2`,
      [amount, req.user.id]
    );

    await client.query(
      `INSERT INTO payouts (id,seller_id,amount)
       VALUES ($1,$2,$3)`,
      [uuidv4(), req.user.id, amount]
    );

    await client.query("COMMIT");

    res.json({
      success: true,
      message: "Payout request submitted for admin review."
    });
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: error.message });
  } finally {
    client.release();
  }
});

// SELLER SUBSCRIPTION CHECKOUT
app.post(
  "/api/subscriptions/checkout",
  auth,
  seller,
  paymentLimiter,
  async (req, res) => {
    try {
      const planName = String(req.body.plan || "");
      const plan = PLANS[planName];

      if (!plan || planName === "starter") {
        return res.status(400).json({ error: "Choose a paid seller plan." });
      }

      if (!process.env.APP_URL) {
        return res.status(503).json({ error: "Website URL is not configured." });
      }

      const user = await pool.query(
        "SELECT email FROM users WHERE id=$1",
        [req.user.id]
      );

      const reference = newReference("GJCS");

      await pool.query(
        `INSERT INTO transactions
         (id,user_id,reference,amount,currency,purpose,metadata)
         VALUES ($1,$2,$3,$4,$5,'subscription',$6)`,
        [
          uuidv4(),
          req.user.id,
          reference,
          plan.price,
          CURRENCY,
          JSON.stringify({ plan: planName, user_id: req.user.id })
        ]
      );

      const payment = await paystackRequest("/transaction/initialize", {
        email: user.rows[0].email,
        amount: Math.round(plan.price * 100),
        currency: CURRENCY,
        reference,
        callback_url: process.env.APP_URL.replace(/\/$/, "") +
          "/payment-return.html",
        metadata: {
          plan: planName,
          user_id: req.user.id
        }
      });

      res.json({
        success: true,
        authorization_url: payment.authorization_url,
        reference
      });
    } catch (error) {
      res.status(400).json({
        error: error.message || "Subscription checkout failed."
      });
    }
  }
);

// ADMIN: CREATE FIRST ADMIN ACCOUNT
app.post("/api/admin/setup", authLimiter, async (req, res) => {
  try {
    if (
      !process.env.ADMIN_SETUP_TOKEN ||
      req.body.setup_token !== process.env.ADMIN_SETUP_TOKEN
    ) {
      return res.status(403).json({
        error: "Invalid admin setup authorization."
      });
    }

    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").toLowerCase().trim();
    const password = String(req.body.password || "");

    if (
      !name ||
      !validEmail(email) ||
      password.length < 12
    ) {
      return res.status(400).json({
        error: "Enter a name, valid email and password of at least 12 characters."
      });
    }

    const existing = await pool.query(
      "SELECT id FROM users WHERE role='admin' LIMIT 1"
    );

    if (existing.rowCount) {
      return res.status(409).json({
        error: "An admin account already exists."
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users
       (id,name,email,password_hash,role)
       VALUES ($1,$2,$3,$4,'admin')
       RETURNING id,name,email,role`,
      [uuidv4(), name, email, hash]
    );

    res.status(201).json({
      success: true,
      user: result.rows[0]
    });
  } catch (error) {
    res.status(400).json({
      error: error.code === "23505"
        ? "That email is already registered."
        : "Admin setup failed."
    });
  }
});

// ADMIN OVERVIEW
app.get("/api/admin/overview", auth, admin, async (req, res) => {
  try {
    const [users, products, orders, payouts, revenue] = await Promise.all([
      pool.query("SELECT COUNT(*) FROM users"),
      pool.query("SELECT COUNT(*) FROM products WHERE active=TRUE"),
      pool.query("SELECT COUNT(*) FROM orders"),
      pool.query("SELECT COUNT(*) FROM payouts WHERE status='requested'"),
      pool.query(
        `SELECT COALESCE(SUM(total),0) AS total
         FROM orders WHERE payment_status='paid'`
      )
    ]);

    res.json({
      users: Number(users.rows[0].count),
      products: Number(products.rows[0].count),
      orders: Number(orders.rows[0].count),
      pending_payouts: Number(payouts.rows[0].count),
      paid_order_value: Number(revenue.rows[0].total)
    });
  } catch {
    res.status(500).json({ error: "Could not load admin overview." });
  }
});

// ADMIN ORDER LIST
app.get("/api/admin/orders", auth, admin, async (req, res) => {
  const result = await pool.query(
    `SELECT o.*,u.name AS buyer_name,u.email AS buyer_email
     FROM orders o
     JOIN users u ON u.id=o.buyer_id
     ORDER BY o.created_at DESC
     LIMIT 300`
  );

  res.json(result.rows);
});

// ADMIN: COMPLETE FULFILLED ORDER
app.post("/api/admin/orders/:id/complete", auth, admin, async (req, res) => {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const orderResult = await client.query(
      "SELECT * FROM orders WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    if (!orderResult.rowCount) {
      throw new Error("Order not found.");
    }

    const order = orderResult.rows[0];

    if (
      order.payment_status !== "paid" ||
      order.status !== "processing"
    ) {
      throw new Error("Only paid processing orders can be completed.");
    }

    const items = await client.query(
      "SELECT seller_id,seller_net FROM order_items WHERE order_id=$1",
      [order.id]
    );

    for (const item of items.rows) {
      const balance = await client.query(
        "SELECT pending FROM seller_balances WHERE seller_id=$1 FOR UPDATE",
        [item.seller_id]
      );

      if (
        !balance.rowCount ||
        Number(balance.rows[0].pending) < Number(item.seller_net)
      ) {
        throw new Error("Seller pending balance needs manual review.");
      }

      await client.query(
        `UPDATE seller_balances
         SET pending=pending-$1,
             available=available+$1
         WHERE seller_id=$2`,
        [item.seller_net, item.seller_id]
      );
    }

    await client.query(
      "UPDATE orders SET status='completed' WHERE id=$1",
      [order.id]
    );

    await client.query("COMMIT");

    res.json({ success: true, message: "Order completed." });
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: error.message });
  } finally {
    client.release();
  }
});

// ADMIN: CONFIRM A REFUND ALREADY PROCESSED IN PAYSTACK
app.post("/api/admin/orders/:id/refund-confirmed", auth, admin, async (req, res) => {
  const refundReference = String(req.body.refund_reference || "").trim();
  const note = String(req.body.note || "").trim();

  if (!refundReference) {
    return res.status(400).json({
      error: "Enter the Paystack refund reference."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const orderResult = await client.query(
      "SELECT * FROM orders WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    if (!orderResult.rowCount) {
      throw new Error("Order not found.");
    }

    const order = orderResult.rows[0];

    if (
      !["paid", "paid_review"].includes(order.payment_status) ||
      !["processing", "review"].includes(order.status) ||
      order.refund_status !== "none"
    ) {
      throw new Error(
        "This order is not eligible for this refund confirmation. Completed orders need manual financial reconciliation."
      );
    }

    const items = await client.query(
      "SELECT * FROM order_items WHERE order_id=$1",
      [order.id]
    );

    if (order.status === "processing") {
      // Restore stock because it was deducted after payment.
      for (const item of items.rows) {
        await client.query(
          "UPDATE products SET stock=stock+$1 WHERE id=$2",
          [item.quantity, item.product_id]
        );

        // Remove the seller's pending earnings.
        const balance = await client.query(
          "SELECT pending FROM seller_balances WHERE seller_id=$1 FOR UPDATE",
          [item.seller_id]
        );

        if (
          !balance.rowCount ||
          Number(balance.rows[0].pending) < Number(item.seller_net)
        ) {
          throw new Error("Seller balance needs manual refund reconciliation.");
        }

        await client.query(
          `UPDATE seller_balances
           SET pending=pending-$1
           WHERE seller_id=$2`,
          [item.seller_net, item.seller_id]
        );
      }
    }

    await client.query(
      `INSERT INTO refunds
       (id,order_id,admin_id,amount,refund_reference,note)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [
        uuidv4(),
        order.id,
        req.user.id,
        order.total,
        refundReference,
        note
      ]
    );

    await client.query(
      `UPDATE orders
       SET payment_status='refunded',
           status='refunded',
           refund_status='completed'
       WHERE id=$1`,
      [order.id]
    );

    await client.query(
      "UPDATE transactions SET status='refunded' WHERE order_id=$1",
      [order.id]
    );

    await client.query("COMMIT");

    res.json({
      success: true,
      message: "Refund recorded. Keep the Paystack refund receipt."
    });
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: error.message });
  } finally {
    client.release();
  }
});

// ADMIN PAYOUT LIST
app.get("/api/admin/payouts", auth, admin, async (req, res) => {
  const result = await pool.query(
    `SELECT p.*,u.name AS seller_name,u.email
     FROM payouts p
     JOIN users u ON u.id=p.seller_id
     ORDER BY p.created_at DESC`
  );

  res.json(result.rows);
});

// ADMIN: MARK MANUAL PAYOUT AS PAID OR REJECTED
app.post("/api/admin/payouts/:id/resolve", auth, admin, async (req, res) => {
  const decision = req.body.decision;
  const note = String(req.body.payment_note || "").trim();

  if (!["paid", "rejected"].includes(decision)) {
    return res.status(400).json({
      error: "Choose paid or rejected."
    });
  }

  if (decision === "paid" && !note) {
    return res.status(400).json({
      error: "Enter the actual transfer reference or payment note."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const payoutResult = await client.query(
      "SELECT * FROM payouts WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    if (
      !payoutResult.rowCount ||
      payoutResult.rows[0].status !== "requested"
    ) {
      throw new Error("Payout not found or already resolved.");
    }

    const payout = payoutResult.rows[0];

    if (decision === "paid") {
      // Only mark paid after the actual manual bank/mobile-money transfer.
      await client.query(
        `UPDATE seller_balances
         SET paid=paid+$1
         WHERE seller_id=$2`,
        [payout.amount, payout.seller_id]
      );
    } else {
      await client.query(
        `UPDATE seller_balances
         SET available=available+$1
         WHERE seller_id=$2`,
        [payout.amount, payout.seller_id]
      );
    }

    await client.query(
      `UPDATE payouts
       SET status=$1,payment_note=$2
       WHERE id=$3`,
      [decision, note, payout.id]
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

// ADMIN PRODUCT LIST
app.get("/api/admin/products", auth, admin, async (req, res) => {
  const result = await pool.query(
    `SELECT p.*,u.name AS seller_name,u.email AS seller_email
     FROM products p
     JOIN users u ON u.id=p.seller_id
     ORDER BY p.created_at DESC
     LIMIT 300`
  );

  res.json(result.rows);
});

// ERROR HANDLER
app.use((error, req, res, next) => {
  console.error("Request error:", error.message);

  if (res.headersSent) return next(error);

  res.status(400).json({
    error: error.message || "Request failed."
  });
});

// START SERVER
async function start() {
  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL is required.");
  }

  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    throw new Error("JWT_SECRET must be at least 32 characters.");
  }

  await initializeDatabase();

  app.listen(PORT, () => {
    console.log("Global JobConnect is running on port " + PORT);
  });
}

start().catch(error => {
  console.error("Startup failed:", error.message);
  process.exit(1);
});

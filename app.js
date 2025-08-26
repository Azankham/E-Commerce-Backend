require("dotenv").config();
const express = require("express");
const app = express();
const cors = require("cors");
const mongoose = require("mongoose");
const User = require("./models/User");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const authMiddleware = require("./middleware/auth");
const connectDB = require("./config/db");
// Add these near other require statements
const Razorpay = require("razorpay");
const crypto = require("crypto");

// const PORT = process.env.PORT || 5000;
// const MONGODB_URL = "mongodb://localhost:27017/ecommerce";
const JWT_SECRET = "my_simple_jwt_secret";

app.use(cors());
app.use(express.json());

app.get("/api/hello", (req, res) => {
  res.json({ message: "Hello from backend!" });
});

// Register
app.post("/api/register", async (req, res) => {
  const { username, email, password } = req.body;
  try {
    const existingUser = await User.findOne({ $or: [{ email }, { username }] });
    if (existingUser) {
      return res.status(400).json({ message: "User already exists" });
    }
    const hashedPassword = await bcrypt.hash(password, 10);
    const user = new User({ username, email, password: hashedPassword });
    await user.save();
    res.status(201).json({ message: "User registered successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// Login
app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(400).json({ message: "Invalid credentials" });
    }
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ message: "Invalid credentials" });
    }
    const token = jwt.sign({ userId: user._id }, JWT_SECRET, {
      expiresIn: "7d",
    });
    res.json({ token, user: { username: user.username, email: user.email } });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// Logout (client should delete token, but endpoint for completeness)
app.post("/api/logout", (req, res) => {
  // For JWT, logout is handled client-side by deleting the token
  res.json({ message: "Logged out successfully" });
});

// Protected route example: Add to cart
app.post("/api/addtocart", authMiddleware, async (req, res) => {
  // Logic to add item to cart for the user identified by req.user.userId
  console.log("Added to cart for user:", req.user.userId);
  // You can find the user like this:
  // const user = await User.findById(req.user.userId);
  res.json({ message: "Item added to cart successfully" });
});

// Protected route example: Get cart data
app.get("/api/getcart", authMiddleware, async (req, res) => {
  // Logic to retrieve cart items for the user identified by req.user.userId
  console.log("Getting cart for user:", req.user.userId);
  res.json({ items: [] }); // sending dummy data
});

// -----------------------------------------------------//
// Initialize Razorpay (add after JWT_SECRET)
const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET,
});
// Create Razorpay Order (Protected route - user must be logged in)
app.post("/api/create-order", authMiddleware, async (req, res) => {
  const { amount } = req.body; // Amount in INR (e.g., 500 for ₹500)

  try {
    const options = {
      amount: amount * 100, // Convert to paise (₹1 = 100 paise)
      currency: "INR",
      receipt: `receipt_${Date.now()}`,
    };

    const order = await razorpay.orders.create(options);
    res.json({
      success: true,
      order,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      message: "Failed to create order",
    });
  }
});

// Verify Payment (Webhook or direct verification)
app.post("/api/verify-payment", authMiddleware, async (req, res) => {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } =
    req.body;

  // Create SHA256 signature
  const generatedSignature = crypto
    .createHmac(
      "sha256",
      process.env.RAZORPAY_KEY_SECRET || "YOUR_RAZORPAY_KEY_SECRET"
    )
    .update(`${razorpay_order_id}|${razorpay_payment_id}`)
    .digest("hex");

  if (generatedSignature === razorpay_signature) {
    // Payment successful - update your database here
    // Example: Save payment details to user's order history
    await User.findByIdAndUpdate(req.user.userId, {
      $push: {
        orders: {
          orderId: razorpay_order_id,
          paymentId: razorpay_payment_id,
          amount: req.body.amount,
          status: "completed",
          date: new Date(),
        },
      },
    });

    res.json({
      success: true,
      message: "Payment verified successfully",
    });
  } else {
    res.status(400).json({
      success: false,
      message: "Invalid payment signature",
    });
  }
});
// -------------------------------//

// Start Server
const start = async () => {
  try {
    await connectDB(process.env.MONGO_URI); // Pass URI here

    const PORT = process.env.PORT || 5000;
    app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
  } catch (error) {
    console.error("Server startup error:", error.message);
  }
};

start();

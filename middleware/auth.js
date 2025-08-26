const jwt = require("jsonwebtoken");
const JWT_SECRET = "my_simple_jwt_secret"; // Should be the same as in app.js

const authMiddleware = (req, res, next) => {
  let token = req.header("auth-token");

  // Debug logging
  console.log("auth-token header:", token);
  console.log("Authorization header:", req.header("Authorization"));

  // Also check Authorization header (Bearer token)
  if (!token && req.header("Authorization")) {
    const authHeader = req.header("Authorization");
    if (authHeader.startsWith("Bearer ")) {
      token = authHeader.substring(7);
    }
  }

  if (!token) {
    return res.status(401).json({ message: "No token, authorization denied" });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    console.log("JWT verification error:", err.message);
    res.status(401).json({ message: "Token is not valid" });
  }
};

module.exports = authMiddleware;

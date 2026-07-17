require("dotenv").config();

/* ════════════════════════════════════════════════════════════
   UNICONNECT SERVER  —  Production Ready  —  v2.0
   ════════════════════════════════════════════════════════════ */

const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const multer = require("multer");
const http = require("http");
const { Server } = require("socket.io");
const fs = require("fs");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
const rateLimit = require("express-rate-limit");

/* ─── APP SETUP ─────────────────────────────────────────────── */

const app = express();
const server = http.createServer(app);
const allowedOrigins = (process.env.CLIENT_ORIGIN || "")
    .split(",")
    .map(origin => origin.trim())
    .filter(Boolean);
const corsOptions = {
    origin(origin, cb) {
        if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) return cb(null, true);
        return cb(new Error("Origin not allowed by CORS"));
    }
};
const io = new Server(server, { cors: corsOptions });

app.use(cors(corsOptions));
app.use(express.json());
app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    next();
});

// Request Logger
app.use((req, res, next) => {
    console.log(`[${new Date().toLocaleTimeString()}] ${req.method} ${req.url}`);
    next();
});

/* ─── STATIC FILES ──────────────────────────────────────────── */

if (!fs.existsSync("uploads")) fs.mkdirSync("uploads");
app.use("/uploads", express.static("uploads"));
app.use("/", express.static("frontend")); // serve all HTML/CSS/JS files

/* ─── DATABASE ──────────────────────────────────────────────── */

mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log("✅ MongoDB Connected"))
    .catch(err => console.error("❌ DB Error:", err));

/* ─── EMAIL (Nodemailer + Gmail SMTP) ───────────────────────── */

let transporter = null;

if (process.env.GMAIL_USER && process.env.GMAIL_PASS &&
    process.env.GMAIL_PASS !== "your_16_char_app_password") {
    transporter = nodemailer.createTransport({
        service: "gmail",
        auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_PASS }
    });
    console.log("✉️  Email service ready (Gmail)");
} else {
    console.log("⚠️  Gmail not configured. OTP will appear in console.");
}

async function sendEmail(to, subject, html) {
    if (transporter) {
        try {
            await transporter.sendMail({
                from: `"UniConnect" <${process.env.GMAIL_USER}>`,
                to, subject, html
            });
        } catch (err) {
            console.error("Email send failed:", err.message);
            console.log(`📧 [CONSOLE FALLBACK] OTP email to ${to}`);
        }
    }
    // Always log for dev purposes
    console.log(`📧 Email → ${to} | Subject: ${subject}`);
}

/* ─── MODELS ─────────────────────────────────────────────────── */
const User = require("./models/user");
const Post = require("./models/post");
const Comment = require("./models/comment");
const Event = require("./models/event");
const ChatRequest = require("./models/chat_request");
const Message = require("./models/message");
const Notification = require("./models/notification");
const Admin = require("./models/admin");
const GroupMessage = require("./models/group_message");
const Group = require("./models/group");
const Report = require("./models/report");
const Request = require("./models/request");
const CampusHub = require("./models/campus_hub");

/* ─── ONLINE USERS MAP ──────────────────────────────────────── */
// Declared here so both routes and Socket.IO can access it
let onlineUsers = {};

/* ─── DEFAULT ADMIN ─────────────────────────────────────────── */

async function createAdmin() {
    if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) {
        console.warn("Admin account not synced: ADMIN_EMAIL and ADMIN_PASSWORD are required.");
        return;
    }
    // Always sync admin password from .env so stale DB hashes never block login
    const hashed = await bcrypt.hash(process.env.ADMIN_PASSWORD, 10);
    await Admin.findOneAndUpdate(
        { email: process.env.ADMIN_EMAIL },
        { email: process.env.ADMIN_EMAIL, password: hashed },
        { upsert: true, returnDocument: "after" }
    );
    console.log("✅ Admin account synced →", process.env.ADMIN_EMAIL);
}

async function seedGroups() {
    const count = await Group.countDocuments();
    if (count === 0) {
        const defaultGroups = [
            { id: 'placements', name: 'Placements', members: 243, category: 'Career', icon: 'briefcase', description: 'Updates, opportunities, and resources related to campus placements.' },
            { id: 'internship', name: 'Internship', members: 187, category: 'Career', icon: 'activity', description: 'Find and share internship opportunities for all departments.' },
            { id: 'projects', name: 'Projects', members: 156, category: 'Technical', icon: 'grid', description: 'Collaborate on open-source and campus development projects.' },
            { id: 'exam', name: 'Exam', members: 312, category: 'Academic', icon: 'edit', description: 'Discuss preparations, schedules, and past papers.' },
            { id: 'events', name: 'Events', members: 98, category: 'Social', icon: 'calendar', description: 'Central hub for all upcoming campus activities and festivals.' },
            { id: 'study', name: 'Study Material', members: 134, category: 'Academic', icon: 'inbox', description: 'Share and download notes, books, and lecture records.' },
            { id: 'general', name: 'General', members: 276, category: 'Social', icon: 'chat', description: 'The casual lounge for all campus discussions.' }
        ];
        await Group.insertMany(defaultGroups);
        console.log("✅ Default groups seeded");
    }
}

createAdmin().catch(err => console.error("createAdmin error:", err));
seedGroups().catch(err => console.error("seedGroups error:", err));

/* ─── RATE LIMITERS ─────────────────────────────────────────── */

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 50,
    message: { message: "Too many login attempts. Please wait 15 minutes." }
});

const otpLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: { message: "Too many OTP requests. Please wait 15 minutes." }
});

const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 5,
    message: { message: "Too many registrations from this IP. Try again later." }
});

const availabilityLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 300,
    message: { message: "Too many requests. Please try again later." }
});

/* ─── JWT MIDDLEWARE ────────────────────────────────────────── */

function authAdmin(req, res, next) {
    const token = req.headers["authorization"];
    if (!token) return res.status(401).json({ message: "Unauthorized" });
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (!decoded.isAdmin) return res.status(403).json({ message: "Forbidden" });
        req.admin = decoded;
        next();
    } catch {
        res.status(401).json({ message: "Invalid or expired token" });
    }
}

function authUser(req, res, next) {
    const token = req.headers["authorization"];
    if (!token) return res.status(401).json({ message: "Unauthorized" });
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded;
        next();
    } catch {
        res.status(401).json({ message: "Invalid or expired token" });
    }
}

/* ─── FILE UPLOAD (with type + size validation) ─────────────── */

const imageFilter = (req, file, cb) => {
    const allowed = ["image/jpeg", "image/jpg", "image/png", "image/gif", "image/webp"];
    if (allowed.includes(file.mimetype)) {
        cb(null, true);
    } else {
        cb(new Error("Only image files are allowed (JPG, PNG, GIF, WEBP)"), false);
    }
};

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, "uploads/"),
    filename: (req, file, cb) => {
        const safe = file.originalname.replace(/[^a-zA-Z0-9._-]/g, "_");
        cb(null, Date.now() + "_" + safe);
    }
});

const upload = multer({
    storage,
    fileFilter: imageFilter,
    limits: { fileSize: 5 * 1024 * 1024 }  // 5 MB max
});

const eventFileFilter = (req, file, cb) => {
    const allowed = [
        "image/jpeg", "image/jpg", "image/png", "image/webp", "image/gif",
        "video/mp4", "video/mpeg", "video/quicktime",
        "application/pdf"
    ];
    if (allowed.includes(file.mimetype)) {
        cb(null, true);
    } else {
        cb(new Error("Invalid file type. Allowed: Images, Videos, and PDFs."), false);
    }
};

const eventUpload = multer({
    storage,
    fileFilter: eventFileFilter,
    limits: { fileSize: 100 * 1024 * 1024 } // 100MB for video support
});

const chatFileFilter = (req, file, cb) => {
    cb(null, true);
};

const chatUpload = multer({
    storage,
    fileFilter: chatFileFilter,
    limits: { fileSize: 15 * 1024 * 1024 } // 15MB max limit
});


/* ─── HELPERS ───────────────────────────────────────────────── */

function escapeHtml(str) {
    if (!str) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

function extractTags(content) {
    const matches = content.match(/#([a-zA-Z0-9_]+)/g) || [];
    return [...new Set(matches.map(m => m.slice(1).toLowerCase()))];
}

const BANNED_WORDS = ["scam", "abuse", "offensive", "hack", "illegal"]; // Expand this list as needed

function moderateContent(text) {
    const lower = text.toLowerCase();
    for (const word of BANNED_WORDS) {
        if (lower.includes(word)) return { clean: false, word };
    }
    return { clean: true };
}

async function createNotification(userId, type, message, link = "", extraData = {}) {
    try {
        await Notification.create({ user_id: String(userId), type, message, link });
        // Push real-time notification if user is online
        const socketId = onlineUsers[String(userId)];
        if (socketId) {
            io.to(socketId).emit("new_notification", { type, message, link, ...extraData });
        }
    } catch (err) {
        console.error("Notification error:", err.message);
    }
}

/* ══════════════════════════════════════════════════════════════
   API ROUTES
   ══════════════════════════════════════════════════════════════ */

/* ─── OTP ───────────────────────────────────────────────────── */

let otpStore = {};

app.post("/api/send-otp", otpLimiter, async (req, res) => {
    try {
        const { email, checkExists } = req.body;
        if (!email) return res.status(400).json({ message: "Email is required" });

        if (checkExists) {
            const user = await User.findOne({ email });
            if (!user) return res.status(404).json({ message: "No account found with this email" });
        }

        const otp = Math.floor(100000 + Math.random() * 900000);
        otpStore[email] = { code: otp, expires: Date.now() + 5 * 60 * 1000 };

        console.log(`\n🔑 OTP for ${email}: ${otp} (expires in 5 min)\n`);

        const html = `
        <div style="font-family:Arial,sans-serif;max-width:420px;margin:auto;
                    padding:30px;border:1px solid #e5e7eb;border-radius:12px;">
            <div style="text-align:center;margin-bottom:20px">
                <h2 style="color:#667eea;margin:0">🎓 UniConnect</h2>
                <p style="color:#6b7280;margin:4px 0">Anonymous College Social Platform</p>
            </div>
            <p style="color:#374151">Here is your verification OTP:</p>
            <div style="background:#f0f2f5;border-radius:8px;padding:20px;text-align:center;margin:20px 0">
                <span style="font-size:36px;font-weight:bold;color:#667eea;letter-spacing:8px">${otp}</span>
            </div>
            <p style="color:#6b7280;font-size:14px">⏱ This OTP expires in <strong>5 minutes</strong>.</p>
            <p style="color:#9ca3af;font-size:12px">If you did not request this, please ignore this email.</p>
        </div>`;

        await sendEmail(email, "UniConnect — Verification OTP", html);
        res.json({ message: "OTP sent to your email" });

    } catch (err) {
        console.error(err);
        res.status(500).json({ message: "Failed to send OTP" });
    }
});

app.post("/api/verify-otp", (req, res) => {
    const { email, otp } = req.body;
    const entry = otpStore[email];

    if (!entry) return res.json({ success: false, message: "No OTP found. Request a new one." });
    if (Date.now() > entry.expires) { delete otpStore[email]; return res.json({ success: false, message: "OTP expired. Request a new one." }); }
    if (String(entry.code) !== String(otp)) return res.json({ success: false, message: "Invalid OTP." });

    // Note: We don't delete here if we want to follow up with a password reset
    // But since this is a general verification, let's keep it and add a specific reset endpoint
    res.json({ success: true, message: "Email verified!" });
});

app.post("/api/reset-password", async (req, res) => {
    try {
        const { email, otp, newPassword } = req.body;
        const entry = otpStore[email];

        if (!entry) return res.status(400).json({ message: "No OTP found. Request a new one." });
        if (Date.now() > entry.expires) { delete otpStore[email]; return res.status(400).json({ message: "OTP expired." }); }
        if (String(entry.code) !== String(otp)) return res.status(400).json({ message: "Invalid OTP." });

        if (!newPassword || newPassword.length < 6) {
            return res.status(400).json({ message: "Password must be at least 6 characters." });
        }

        const hashed = await bcrypt.hash(newPassword, 10);
        const user = await User.findOneAndUpdate({ email }, { password: hashed });

        if (!user) return res.status(404).json({ message: "User not found." });

        delete otpStore[email];
        res.json({ message: "Password reset successful! You can now login." });

    } catch (err) {
        console.error(err);
        res.status(500).json({ message: "Server error" });
    }
});

app.post("/api/verify-2fa", async (req, res) => {
    const { email, otp } = req.body;
    const entry = otpStore[email];

    if (!entry || !entry.login_user) return res.status(400).json({ message: "Invalid session" });
    if (Date.now() > entry.expires) { delete otpStore[email]; return res.status(400).json({ message: "OTP expired" }); }
    if (String(entry.code) !== String(otp)) return res.status(400).json({ message: "Invalid OTP" });

    const user = entry.login_user;
    const token = jwt.sign({ id: user._id, isAdmin: false }, process.env.JWT_SECRET, { expiresIn: "7d" });

    delete otpStore[email];
    res.json({
        message: "Login successful",
        token,
        user: {
            _id: user._id,
            name: user.name,
            email: user.email,
            anonymous_name: user.anonymous_name,
            profile_picture: user.profile_picture
        }
    });
});

/* ─── REGISTER ──────────────────────────────────────────────── */

app.post("/api/check-availability", availabilityLimiter, async (req, res) => {
    try {
        const { email, anonymous_name } = req.body;
        if (email) {
            const user = await User.findOne({ email });
            if (user) {
                return res.json({ registered: true, message: "This email is already registered" });
            }
        }
        if (anonymous_name) {
            const user = await User.findOne({ anonymous_name });
            if (user) {
                return res.json({ registered: true, message: "This anonymous name is taken. Choose another." });
            }
        }
        return res.json({ registered: false });
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: "Server error" });
    }
});

app.post("/api/register", registerLimiter, upload.single("idcard"), async (req, res) => {
    try {
        const { name, email, password, anonymous_name } = req.body;

        if (!name || !email || !password || !anonymous_name)
            return res.status(400).json({ message: "All fields are required" });

        if (password.length < 6)
            return res.status(400).json({ message: "Password must be at least 6 characters" });

        if (!req.file)
            return res.status(400).json({ message: "College ID card image is required" });

        const emailUsed = await User.findOne({ email });
        if (emailUsed) return res.json({ message: "This email is already registered" });

        const anonUsed = await User.findOne({ anonymous_name });
        if (anonUsed) return res.json({ message: "This anonymous name is taken. Choose another." });

        const hashed = await bcrypt.hash(password, 10);

        await User.create({
            name,
            email,
            password: hashed,
            anonymous_name,
            id_card_image: req.file.filename,
            verified: false,
            verification_status: "pending"
        });

        res.json({ message: "Account created! Waiting for admin approval." });

    } catch (err) {
        console.error(err);
        if (err.code === 11000) return res.json({ message: "Email or anonymous name already in use" });
        res.status(500).json({ message: "Server error" });
    }
});

/* ─── LOGIN ─────────────────────────────────────────────────── */

app.post("/api/login", loginLimiter, async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email });
        if (!user) return res.status(400).json({ message: "No account found with this email" });

        // Try bcrypt compare first
        let match = await bcrypt.compare(password, user.password);

        // Migration fallback: if stored password is plain-text (from old DB), re-hash it
        if (!match && password === user.password) {
            const hashed = await bcrypt.hash(password, 10);
            await User.findByIdAndUpdate(user._id, { password: hashed });
            match = true;
            console.log("🔄 Auto-migrated plain-text password to bcrypt for:", email);
        }

        if (!match) return res.status(400).json({ message: "Incorrect password" });

        if (!user.verified) {
            const msg = user.verification_status === "rejected"
                ? "Your account was rejected by admin. Please contact support."
                : "Your account is pending admin approval. Please check back soon.";
            return res.status(403).json({ message: msg });
        }

        const token = jwt.sign(
            { id: user._id, isAdmin: false },
            process.env.JWT_SECRET,
            { expiresIn: "7d" }
        );

        if (user.two_factor_enabled) {
            const otp = Math.floor(100000 + Math.random() * 900000);
            otpStore[user.email] = { code: otp, expires: Date.now() + 5 * 60 * 1000, login_user: user };

            await sendEmail(user.email, "UniConnect Login OTP", `
                <h2>Login Verification</h2>
                <p>Your one-time password for login is: <strong>${otp}</strong></p>
            `);

            return res.json({ message: "2FA_REQUIRED", email: user.email });
        }

        res.json({
            message: "Login successful",
            token,
            user: {
                _id: user._id,
                name: user.name,
                email: user.email,
                anonymous_name: user.anonymous_name,
                bio: user.bio,
                profile_picture: user.profile_picture,
                two_factor_enabled: user.two_factor_enabled
            }
        });

    } catch (err) {
        console.error(err);
        res.status(500).json({ message: "Server error" });
    }
});

/* ─── ADMIN LOGIN ───────────────────────────────────────────── */

app.post("/admin/login", loginLimiter, async (req, res) => {
    try {
        const { email, password } = req.body;

        const admin = await Admin.findOne({ email });
        if (!admin) return res.status(400).json({ message: "Admin not found" });

        let match = await bcrypt.compare(password, admin.password);

        // Fallback for unexpected plain-text drift
        if (!match && password === admin.password) {
            const hashed = await bcrypt.hash(password, 10);
            await Admin.findByIdAndUpdate(admin._id, { password: hashed });
            match = true;
            console.log("🔄 Auto-migrated plain-text password to bcrypt for admin:", email);
        }

        if (!match) return res.status(400).json({ message: "Wrong password" });

        const token = jwt.sign(
            { email: admin.email, isAdmin: true },
            process.env.JWT_SECRET,
            { expiresIn: "8h" }
        );
        res.json({ message: "Login successful", token });

    } catch (err) {
        console.error(err);
        res.status(500).json({ message: "Server error" });
    }
});

/* ─── ADMIN ROUTES ──────────────────────────────────────────── */

app.get("/admin/pending", authAdmin, async (req, res) => {
    const users = await User.find({ verification_status: "pending" });
    res.json(users);
});

app.post("/admin/verify/:id", authAdmin, async (req, res) => {
    const user = await User.findByIdAndUpdate(
        req.params.id,
        { verified: true, verification_status: "approved" },
        { new: true }
    );
    if (user) {
        await createNotification(
            user._id.toString(),
            "approved",
            "🎉 Your account has been approved! You can now login to UniConnect.",
            "index.html"
        );
    }
    res.json({ message: "User approved" });
});

app.post("/admin/reject/:id", authAdmin, async (req, res) => {
    const user = await User.findByIdAndUpdate(
        req.params.id,
        { verification_status: "rejected" },
        { new: true }
    );
    if (user) {
        await createNotification(
            user._id.toString(),
            "rejected",
            "Your account registration was reviewed and could not be approved. Please re-register with a valid ID.",
            ""
        );
    }
    res.json({ message: "User rejected" });
});

// Admin Stats
app.get("/admin/stats", authAdmin, async (req, res) => {
    try {
        const totalUsers = await User.countDocuments();
        const pendingUsers = await User.countDocuments({ verification_status: "pending" });
        const totalPosts = await Post.countDocuments();
        const pendingReports = await Report.countDocuments({ status: "pending" });
        const flaggedPosts = await Post.countDocuments({ status: "flagged" }).catch(() => 0);

        res.json({
            totalUsers: totalUsers || 0,
            pendingUsers: pendingUsers || 0,
            totalPosts: totalPosts || 0,
            pendingReports: pendingReports || 0,
            flaggedPosts: flaggedPosts || 0
        });
    } catch (err) {
        res.status(500).json({ message: "Error fetching stats" });
    }
});

// Admin: List all reports
app.get("/admin/reports", authAdmin, async (req, res) => {
    try {
        const reports = await Report.find().sort({ created_at: -1 });
        console.log(`[Admin] Fetching reports... found ${reports.length}`);

        const detailedReports = await Promise.all(reports.map(async (r) => {
            try {
                const post = await Post.findById(r.post_id).catch(() => null);
                const reporter = await User.findById(r.reporter_id).select("anonymous_name").catch(() => null);
                return {
                    ...r.toObject(),
                    postContent: post ? post.content : "[Transmission Redacted or Deleted]",
                    postImage: post ? post.image : null,
                    postAuthor: post ? post.anonymous_name : "Unknown",
                    reporterName: reporter ? reporter.anonymous_name : "Unknown"
                };
            } catch (err) {
                return { ...r.toObject(), postContent: "[Data Corrupt]", reporterName: "Unknown" };
            }
        }));
        res.json(detailedReports);
    } catch (err) {
        console.error("Admin Reports Error:", err);
        res.status(500).json({ message: "Failed to sync report ledger" });
    }
});

// Admin: Take action on report OR direct post action
app.post("/admin/reports/action/:id", authAdmin, async (req, res) => {
    try {
        const { action, post_id } = req.body;
        const reportId = req.params.id;

        console.log(`[Admin Action] Report: ${reportId}, Action: ${action}, Target: ${post_id}`);

        let targetPostId = post_id;
        let report = null;

        if (reportId && reportId !== "none") {
            report = await Report.findById(reportId);
            if (report) targetPostId = report.post_id;
        }

        if (action === "delete_post") {
            if (!targetPostId) return res.status(400).json({ message: "Post ID required" });
            await Post.findByIdAndDelete(targetPostId);
            await Comment.deleteMany({ post_id: targetPostId });
            await Report.updateMany({ post_id: targetPostId }, { status: "resolved" });
        } else if (action === "hide_post") {
            if (!targetPostId) return res.status(400).json({ message: "Post ID required" });
            await Post.findByIdAndUpdate(targetPostId, { status: "hidden" });
            await Report.updateMany({ post_id: targetPostId }, { status: "resolved" });
        } else if (action === "dismiss") {
            if (reportId && reportId !== "none") {
                await Report.findByIdAndUpdate(reportId, { status: "resolved" });
            } else if (targetPostId) {
                await Report.updateMany({ post_id: targetPostId }, { status: "resolved" });
            }
        }
        res.json({ message: "Moderation action applied successfully" });
    } catch (err) {
        console.error("[Admin Action Error]", err);
        res.status(500).json({ message: "Moderation action failed" });
    }
});

async function getAnalytics(req, res) {
    try {
        // Daily Posts (last 7 days)
        const lastWeek = new Date();
        lastWeek.setDate(lastWeek.getDate() - 7);

        const dailyPosts = await Post.aggregate([
            { $match: { created_at: { $gte: lastWeek } } },
            {
                $group: {
                    _id: { $dateToString: { format: "%Y-%m-%d", date: "$created_at" } },
                    count: { $sum: 1 }
                }
            },
            { $sort: { "_id": 1 } }
        ]);

        res.json({ dailyPosts });
    } catch (err) {
        res.status(500).json({ message: "Analytics error" });
    }
}
app.get("/admin/analytics", authAdmin, getAnalytics);

app.get("/admin/users", authAdmin, async (req, res) => {
    try {
        const users = await User.find().select("-password").sort({ created_at: -1 });
        res.json(users);
    } catch (err) {
        res.status(500).json({ message: "Error fetching users" });
    }
});

app.delete("/admin/users/:id", authAdmin, async (req, res) => {
    try {
        const userId = req.params.id;

        // 1. Delete user record
        const user = await User.findByIdAndDelete(userId);
        if (!user) return res.status(404).json({ message: "User not found" });

        // 2. Cleanup all user activity
        await Post.deleteMany({ user_id: userId });
        await Comment.deleteMany({ user_id: userId });
        await Notification.deleteMany({ user_id: userId });
        await ChatRequest.deleteMany({ $or: [{ from_user: userId }, { to_user: userId }] });
        await Message.deleteMany({ $or: [{ from_user: userId }, { to_user: userId }] });
        await GroupMessage.deleteMany({ user_id: userId });

        res.json({ message: "User and all associated data permanently removed" });
    } catch (err) {
        console.error("User Removal Error:", err.message);
        res.status(500).json({ message: "Server error during user removal" });
    }
});

/* ─── PROFILE ───────────────────────────────────────────────── */

// View any user's public profile
app.get("/api/profile/:id", authUser, async (req, res) => {
    try {
        const isAdmin = req.user.isAdmin;
        let query = User.findById(req.params.id);

        if (isAdmin) {
            // Admins can see everything except password
            query = query.select("-password");
        } else {
            // Students can't see private info
            query = query.select("-password -email -id_card_image");
        }

        const user = await query;
        if (!user) return res.status(404).json({ message: "User not found" });

        const postCount = await Post.countDocuments({ user_id: req.params.id });
        res.json({ ...user.toObject(), postCount, viewerIsAdmin: isAdmin });
    } catch (err) {
        res.status(400).json({ message: "Invalid user ID" });
    }
});

// Update own profile
app.put("/api/profile/update", authUser, async (req, res) => {
    try {
        const { name, bio, anonymous_name, email, password } = req.body;
        const userId = req.user.id;

        if (anonymous_name) {
            const taken = await User.findOne({ anonymous_name, _id: { $ne: userId } });
            if (taken) return res.status(400).json({ message: "Anonymous name already taken" });
        }

        if (email) {
            const taken = await User.findOne({ email, _id: { $ne: userId } });
            if (taken) return res.status(400).json({ message: "Email already taken" });
        }

        const updateData = {};
        if (name !== undefined) updateData.name = name;
        if (bio !== undefined) updateData.bio = bio;
        if (anonymous_name !== undefined) updateData.anonymous_name = anonymous_name;
        if (email !== undefined) updateData.email = email;
        if (password) {
            if (password.length < 6) {
                return res.status(400).json({ message: "Password must be at least 6 characters" });
            }
            updateData.password = await bcrypt.hash(password, 10);
        }

        const updated = await User.findByIdAndUpdate(
            userId,
            updateData,
            { new: true }
        ).select("-password");

        // Propagation: Update all past posts/comments if name changed
        if (anonymous_name) {
            await Post.updateMany({ user_id: userId }, { anonymous_name });
            await Comment.updateMany({ user_id: userId }, { anonymous_name });
            await GroupMessage.updateMany({ user_id: userId }, { user: anonymous_name });
            // Also update chat requests names for historical clarity
            await ChatRequest.updateMany({ from_user: userId }, { from_name: anonymous_name });
        }

        res.json({ message: "Profile updated!", user: updated });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Upload profile picture
app.post("/api/profile/picture", authUser, upload.single("picture"), async (req, res) => {
    try {
        if (!req.file) return res.status(400).json({ message: "No file uploaded" });

        const updated = await User.findByIdAndUpdate(
            req.user.id,
            { profile_picture: req.file.filename },
            { new: true }
        ).select("-password");

        // Propagation: Update all past posts/comments with new profile picture
        await Post.updateMany({ user_id: req.user.id }, { profile_picture: req.file.filename });
        await Comment.updateMany({ user_id: req.user.id }, { profile_picture: req.file.filename });
        await GroupMessage.updateMany({ user_id: req.user.id }, { profile_picture: req.file.filename });

        res.json({ message: "Profile picture updated!", filename: req.file.filename, user: updated });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

/* ─── SEARCH ────────────────────────────────────────────────── */

app.get("/api/search", authUser, async (req, res) => {
    try {
        const q = (req.query.q || "").trim();
        if (q.length < 1) return res.json([]);

        const users = await User.find({
            anonymous_name: { $regex: q, $options: "i" },
            verified: true
        }).select("anonymous_name profile_picture bio _id").limit(10);

        res.json(users);
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

//  REPORTING 
app.post("/api/reports", authUser, async (req, res) => {
    try {
        const { post_id, reason, details } = req.body;
        const reporter_id = req.user.id;

        console.log(`🚩 Report Attempt: post=${post_id}, reason=${reason}, by=${reporter_id}`);

        if (!post_id || !reason) return res.status(400).json({ message: "Missing fields" });

        const report = await Report.create({ reporter_id, post_id, reason, details: details || "Manual report" });
        console.log(`✅ Report Saved: id=${report._id}`);

        // Auto-flag post if it gets reported
        await Post.findByIdAndUpdate(post_id, { status: "flagged" });

        res.json({ message: "Transmission reported. The admin has been notified." });
    } catch (err) {
        console.error("❌ Report Error:", err.message);
        res.status(500).json({ message: "Signal report failure" });
    }
});



/* ─── POSTS ─────────────────────────────────────────────────── */

// Create post
app.post("/posts/create", authUser, upload.single("image"), async (req, res) => {
    try {
        const { content } = req.body;
        const userId = req.user.id;

        if (!content || !content.trim())
            return res.status(400).json({ message: "Post content cannot be empty" });

        const user = await User.findById(userId);
        if (!user) return res.status(404).json({ message: "User not found" });

        const tags = extractTags(content);
        const mod = moderateContent(content);

        const post = await Post.create({
            user_id: userId,
            anonymous_name: user.anonymous_name,
            profile_picture: user.profile_picture,
            content: escapeHtml(content),
            image: req.file ? req.file.filename : null,
            tags,
            poll: req.body.poll ? JSON.parse(req.body.poll) : null,
            status: mod.clean ? "approved" : "flagged"
        });

        if (!mod.clean) {
            return res.json({
                message: "Post published, but flagged for review by AI moderation system.",
                post,
                flagged: true
            });
        }

        // Notify tagged users
        for (const tag of tags) {
            const taggedUser = await User.findOne({ anonymous_name: tag });
            if (taggedUser && taggedUser._id.toString() !== userId) {
                await createNotification(
                    taggedUser._id.toString(),
                    "tag",
                    `${user.anonymous_name} mentioned you in a post.`,
                    "forum.html"
                );
            }
        }

        res.json({ message: "Post created", post });

    } catch (err) {
        console.error(err);
        res.status(500).json({ message: "Server error" });
    }
});

// Get all posts — paginated
app.get("/posts/all", async (req, res) => {
    try {
        const page = Math.max(1, parseInt(req.query.page) || 1);
        const limit = Math.min(20, parseInt(req.query.limit) || 10);
        const skip = (page - 1) * limit;

        const total = await Post.countDocuments({ status: { $ne: "hidden" } });
        const posts = await Post.find({ status: { $ne: "hidden" } })
            .sort({ created_at: -1 })
            .skip(skip)
            .limit(limit);

        res.json({
            posts,
            page,
            totalPages: Math.ceil(total / limit),
            hasMore: page < Math.ceil(total / limit)
        });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Trending Tags Aggregation
app.get("/api/tags/trending", async (req, res) => {
    try {
        const last7Days = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
        const tags = await Post.aggregate([
            { $match: { created_at: { $gt: last7Days } } },
            { $unwind: "$tags" },
            { $group: { _id: "$tags", count: { $sum: 1 } } },
            { $sort: { count: -1 } },
            { $limit: 10 }
        ]);
        res.json(tags.map(t => ({ tag: t._id, count: t.count })));
    } catch (err) {
        res.status(500).json([]);
    }
});

// Vote in Poll
app.post("/posts/vote/:id", authUser, async (req, res) => {
    try {
        const { option_index } = req.body;
        const post = await Post.findById(req.params.id);
        if (!post || !post.poll) return res.status(404).json({ message: "Poll not found" });

        const userId = req.user.id;
        // Check if already voted
        const existingVote = post.poll.votes.find(v => v.user_id === userId);
        if (existingVote) {
            existingVote.option_index = option_index; // Change vote
        } else {
            post.poll.votes.push({ user_id: userId, option_index });
        }

        await post.save();
        res.json({ message: "Vote cast!", poll: post.poll });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Get posts by a specific user
app.get("/posts/user/:userId", authUser, async (req, res) => {
    try {
        const isAdmin = req.user.isAdmin;
        let query = { user_id: req.params.userId };

        if (!isAdmin) {
            query.status = { $ne: "hidden" };
        }

        const posts = await Post.find(query).sort({ created_at: -1 });
        res.json(posts);
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Optimized stats endpoint
app.get("/api/stats/user/:userId", authUser, async (req, res) => {
    try {
        const userId = req.params.userId;
        const [postCount, totalLikesResult] = await Promise.all([
            Post.countDocuments({ user_id: userId, status: { $ne: "hidden" } }),
            Post.aggregate([
                { $match: { user_id: userId, status: { $ne: "hidden" } } },
                { $group: { _id: null, totalLikes: { $sum: "$likes" } } }
            ])
        ]);

        res.json({
            postCount,
            impactCount: totalLikesResult[0] ? totalLikesResult[0].totalLikes : 0
        });
    } catch (err) {
        res.status(500).json({ message: "Stats error" });
    }
});

// Like / Unlike toggle
app.post("/posts/like/:id", authUser, async (req, res) => {
    try {
        const post = await Post.findById(req.params.id);
        if (!post) return res.status(404).json({ message: "Post not found" });

        const userId = req.user.id;
        const alreadyLiked = post.liked_by.includes(userId);

        if (alreadyLiked) {
            post.liked_by = post.liked_by.filter(id => id !== userId);
            post.likes = Math.max(0, post.likes - 1);
        } else {
            post.liked_by.push(userId);
            post.likes++;
            if (post.user_id !== userId) {
                const liker = await User.findById(userId);
                await createNotification(
                    post.user_id,
                    "like",
                    `${liker ? liker.anonymous_name : "Someone"} liked your post.`,
                    "forum.html"
                );
            }
        }

        await post.save();
        res.json({ liked: !alreadyLiked, likes: post.likes });

    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Edit post (owner only)
app.put("/posts/edit/:id", authUser, async (req, res) => {
    try {
        const { content } = req.body;
        const post = await Post.findById(req.params.id);
        if (!post) return res.status(404).json({ message: "Post not found" });
        if (post.user_id !== req.user.id) return res.status(403).json({ message: "Not your post" });

        post.content = escapeHtml(content);
        post.tags = extractTags(content);
        post.edited = true;
        post.edited_at = new Date();
        await post.save();

        res.json({ message: "Post updated" });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Delete post (owner only)
app.delete("/posts/delete/:id", authUser, async (req, res) => {
    try {
        const post = await Post.findById(req.params.id);
        if (!post) return res.status(404).json({ message: "Post not found" });
        if (post.user_id !== req.user.id) return res.status(403).json({ message: "Not your post" });

        await Post.findByIdAndDelete(req.params.id);
        await Comment.deleteMany({ post_id: req.params.id });

        res.json({ message: "Post deleted" });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

/* ─── COMMENTS ──────────────────────────────────────────────── */

app.post("/comments/add", authUser, async (req, res) => {
    try {
        const { post_id, content } = req.body;
        const userId = req.user.id;

        if (!content || !content.trim())
            return res.status(400).json({ message: "Comment cannot be empty" });

        const user = await User.findById(userId);
        const comment = await Comment.create({
            post_id,
            user_id: userId,
            anonymous_name: user ? user.anonymous_name : "Unknown",
            profile_picture: user ? user.profile_picture : null,
            content: escapeHtml(content)
        });

        // Notify post owner
        const post = await Post.findById(post_id);
        if (post && post.user_id !== userId) {
            await createNotification(
                post.user_id,
                "comment",
                `${user ? user.anonymous_name : "Someone"} commented on your post.`,
                "forum.html"
            );
        }

        res.json({ message: "Comment added", comment });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

app.get("/comments/:postId", async (req, res) => {
    const comments = await Comment.find({ post_id: req.params.postId })
        .sort({ created_at: 1 });
    res.json(comments);
});

/* ─── NOTIFICATIONS ─────────────────────────────────────────── */

app.get("/api/notifications", authUser, async (req, res) => {
    try {
        const notifications = await Notification.find({ user_id: req.user.id })
            .sort({ created_at: -1 })
            .limit(40);
        const unreadCount = notifications.filter(n => !n.read).length;
        res.json({ notifications, unreadCount });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

app.post("/api/notifications/read/:id", authUser, async (req, res) => {
    await Notification.findByIdAndUpdate(req.params.id, { read: true });
    res.json({ message: "Marked as read" });
});

app.post("/api/notifications/read-all", authUser, async (req, res) => {
    await Notification.updateMany({ user_id: req.user.id, read: false }, { read: true });
    res.json({ message: "All notifications marked as read" });
});

app.delete("/api/notifications/clear-read", authUser, async (req, res) => {
    try {
        await Notification.deleteMany({ user_id: req.user.id, read: true });
        res.json({ message: "Read notifications cleared" });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

app.delete("/api/notifications/clear-all", authUser, async (req, res) => {
    try {
        await Notification.deleteMany({ user_id: req.user.id });
        res.json({ message: "All notifications cleared" });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

app.delete("/api/notifications/:id", authUser, async (req, res) => {
    try {
        await Notification.findOneAndDelete({ _id: req.params.id, user_id: req.user.id });
        res.json({ message: "Notification deleted" });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

/* ─── CHAT REQUESTS ─────────────────────────────────────────── */

app.post("/chat/request", authUser, async (req, res) => {
    try {
        const { to_user } = req.body;
        const userId = req.user.id;

        console.log(`📩 Chat request: from=${userId} → to=${to_user}`);

        if (!to_user) return res.status(400).json({ message: "Missing to_user", status: "error" });
        if (userId === to_user) return res.json({ message: "You cannot chat with yourself", status: "self" });

        const user = await User.findById(userId).select("anonymous_name");

        // Check if already connected (an accepted request exists either direction)
        const accepted = await ChatRequest.findOne({
            $or: [
                { from_user: userId, to_user, status: "accepted" },
                { from_user: to_user, to_user: userId, status: "accepted" }
            ]
        });
        if (accepted) {
            console.log(`🔗 Already connected: ${userId} ↔ ${to_user}`);
            return res.json({ message: "You are already connected! Open chat to start messaging.", status: "connected" });
        }

        // Check if a pending request already exists
        const existing = await ChatRequest.findOne({ from_user: userId, to_user, status: "pending" });
        if (existing) {
            console.log(`⏳ Request already pending: ${userId} → ${to_user}`);
            return res.json({ message: "Request already sent — waiting for their response.", status: "pending" });
        }

        // Create the new request
        await ChatRequest.create({
            from_user: userId,
            from_name: user ? user.anonymous_name : "Unknown",
            to_user
        });

        // Notify the receiver
        await createNotification(
            to_user,
            "chat_request",
            `${user ? '@' + user.anonymous_name : "Someone"} sent you a chat request.`,
            "requests.html"
        );

        console.log(`✅ Request created: from=${userId} to=${to_user}`);
        res.json({ message: "Chat request sent!", status: "sent" });
    } catch (err) {
        console.error("chat/request error:", err);
        res.status(500).json({ message: "Server error", status: "error" });
    }
});

app.get("/chat/requests/:userId", authUser, async (req, res) => {
    const requests = await ChatRequest.find({
        to_user: req.params.userId,
        status: "pending"
    });
    res.json(requests);
});

app.post("/chat/accept/:id", authUser, async (req, res) => {
    try {
        const request = await ChatRequest.findByIdAndUpdate(
            req.params.id, { status: "accepted" }, { returnDocument: "after" }
        );
        if (!request) return res.status(404).json({ message: "Request not found" });

        // Get accepter's anonymous name
        const accepter = await User.findById(req.user.id).select("anonymous_name");
        const accepterName = accepter ? accepter.anonymous_name : "Someone";

        // Notify the original sender via DB notification
        await createNotification(
            request.from_user,
            "chat_request_accepted",
            `🎉 @${accepterName} accepted your chat request! Start chatting now.`,
            "chat.html"
        );

        // Emit IMMEDIATE real-time event to sender if they are online
        const senderSocket = onlineUsers[String(request.from_user)];
        if (senderSocket) {
            io.to(senderSocket).emit("chat_request_accepted", {
                by_user_id: req.user.id,
                by_user_name: accepterName
            });
        }

        res.json({ message: "Request accepted", request });
    } catch (err) {
        console.error("accept error:", err);
        res.status(500).json({ message: "Server error" });
    }
});

app.post("/chat/decline/:id", authUser, async (req, res) => {
    await ChatRequest.findByIdAndUpdate(req.params.id, { status: "declined" });
    res.json({ message: "Request declined" });
});

// Send group/collab/club request
app.post("/api/requests/send", authUser, async (req, res) => {
    try {
        const { to_user, to_name, type, details } = req.body;
        const from_user = req.user.id;
        const user = await User.findById(from_user);

        const request = await Request.create({
            from_user,
            from_name: user ? user.anonymous_name : "Unknown",
            to_user,
            to_name,
            type,
            details
        });

        await createNotification(
            to_user,
            "request",
            `${user ? '@' + user.anonymous_name : "Someone"} sent you a ${type} request.`,
            "requests.html"
        );

        res.json({ message: "Request sent!", request });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Get user's incoming requests
app.get("/api/requests/incoming", authUser, async (req, res) => {
    try {
        const requests = await Request.find({ to_user: req.user.id }).sort({ created_at: -1 });
        res.json(requests);
    } catch (err) {
        res.status(500).json([]);
    }
});

// Update request status
app.post("/api/requests/action/:id", authUser, async (req, res) => {
    try {
        const { action } = req.body; // accept / decline
        const status = action === 'accept' ? 'accepted' : 'declined';
        const request = await Request.findByIdAndUpdate(req.params.id, { status }, { new: true });

        if (request) {
            await createNotification(
                request.from_user,
                "request_update",
                `Your ${request.type} request was ${status}.`,
                "requests.html"
            );

            // If accepted and it's a chat request, initialize conversation
            if (action === 'accept' && request.type === 'chat') {
                await Message.create({
                    from_user: request.to_user,
                    to_user: request.from_user,
                    message: "You can now chat anonymously! Connection established.",
                    created_at: new Date()
                });
            }
        }

        res.json({ message: `Request ${status}`, request });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

/* ─── CHAT HISTORY ──────────────────────────────────────────── */

app.get("/chat/history/:user1/:user2", authUser, async (req, res) => {
    try {
        const { user1, user2 } = req.params;
        const requester = String(req.user.id);
        if (!req.user.isAdmin && requester !== String(user1) && requester !== String(user2)) {
            return res.status(403).json({ message: "You can only view your own chat history" });
        }

        const messages = await Message.find({
            $or: [
                { from_user: user1, to_user: user2 },
                { from_user: user2, to_user: user1 }
            ]
        }).sort({ created_at: 1 }).limit(200);
        res.json(messages);
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

/* ─── GROUP HISTORY ─────────────────────────────────────────── */

app.get("/group/history/:group", authUser, async (req, res) => {
    try {
        const messages = await GroupMessage.find({ group: req.params.group })
            .sort({ created_at: 1 })
            .limit(60);
        res.json(messages);
    } catch (err) {
        res.status(500).json([]);
    }
});

app.get("/api/groups", authUser, async (req, res) => {
    try {
        const groups = await Group.find().sort({ members: -1 });
        res.json(groups);
    } catch (err) {
        res.status(500).json([]);
    }
});

app.post("/api/groups/join/:id", authUser, async (req, res) => {
    try {
        const group = await Group.findOne({ id: req.params.id });
        if (!group) return res.status(404).json({ message: "Group not found" });

        const userId = String(req.user.id);
        group.member_ids = group.member_ids || [];
        if (!group.member_ids.includes(userId)) {
            group.member_ids.push(userId);
            group.members = (group.members || 0) + 1;
            await group.save();
        }

        res.json({ message: "Joined successfully", group });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Mark messages as seen (REST endpoint)
app.post("/chat/seen", authUser, async (req, res) => {
    try {
        const { from_user } = req.body;
        const to_user = req.user.id;
        await Message.updateMany(
            { from_user, to_user, seen: false },
            { seen: true }
        );
        await Message.updateMany(
            { from_user: to_user, to_user: from_user, reactions_seen: false },
            { reactions_seen: true }
        );
        res.json({ message: "Marked as seen" });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Get all recent conversations
app.get("/chat/conversations", authUser, async (req, res) => {
    try {
        const userId = req.user.id;

        const messages = await Message.find({
            $or: [{ from_user: userId }, { to_user: userId }]
        }).sort({ created_at: -1 });

        const seenIds = new Set();
        const conversations = [];

        for (const msg of messages) {
            const otherId = String(msg.from_user) === String(userId) ? msg.to_user : msg.from_user;
            if (!seenIds.has(otherId)) {
                seenIds.add(otherId);
                const otherUser = await User.findById(otherId)
                    .select("anonymous_name profile_picture");

                // Skip conversations with deleted / non-existent users
                if (!otherUser) continue;

                const unreadCount = await Message.countDocuments({
                    from_user: otherId,
                    to_user: userId,
                    seen: false
                });

                const unreadReactionsCount = await Message.countDocuments({
                    from_user: userId,
                    to_user: otherId,
                    reactions_seen: false
                });

                let lastReactionEmoji = null;
                if (unreadReactionsCount > 0) {
                    const lastReactedMsg = await Message.findOne({
                        from_user: userId,
                        to_user: otherId,
                        reactions_seen: false,
                        "reactions.0": { $exists: true }
                    }).sort({ created_at: -1 });
                    if (lastReactedMsg && lastReactedMsg.reactions.length > 0) {
                        lastReactionEmoji = lastReactedMsg.reactions[lastReactedMsg.reactions.length - 1].emoji;
                    }
                }

                conversations.push({
                    userId: otherId,
                    anonymous_name: otherUser.anonymous_name,
                    profile_picture: otherUser.profile_picture || null,
                    lastMessage: msg.message,
                    lastTime: msg.created_at,
                    unreadCount: unreadCount,
                    unreadReactionsCount: unreadReactionsCount,
                    lastReactionEmoji: lastReactionEmoji
                });
            }
        }

        res.json(conversations);
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Upload chat media
app.post("/chat/upload", authUser, upload.single("image"), async (req, res) => {
    try {
        if (!req.file) return res.status(400).json({ message: "No file uploaded" });
        res.json({ filename: req.file.filename });
    } catch (err) {
        res.status(500).json({ message: "Upload failed" });
    }
});

// Upload general chat attachment file
app.post("/chat/upload-file", authUser, chatUpload.single("file"), async (req, res) => {
    try {
        if (!req.file) return res.status(400).json({ message: "No file uploaded" });
        res.json({
            filename: req.file.filename,
            originalname: req.file.originalname,
            size: req.file.size,
            mimetype: req.file.mimetype
        });
    } catch (err) {
        res.status(500).json({ message: "Upload failed" });
    }
});

// Unsend Direct Message
app.delete("/chat/unsend/:id", authUser, async (req, res) => {
    try {
        const msg = await Message.findById(req.params.id);
        if (!msg) return res.status(404).json({ message: "Message not found" });
        if (String(msg.from_user) !== String(req.user.id)) {
            return res.status(403).json({ message: "Unauthorized deletion" });
        }
        await Message.findByIdAndDelete(req.params.id);
        io.emit("message_deleted", { msgId: req.params.id, to_user: msg.to_user, from_user: msg.from_user });
        res.json({ message: "Message unsent successfully" });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// React to Direct Message
app.post("/chat/react/:id", authUser, async (req, res) => {
    try {
        const { emoji } = req.body;
        const userId = req.user.id;
        const msg = await Message.findById(req.params.id);
        if (!msg) return res.status(404).json({ message: "Message not found" });

        msg.reactions = msg.reactions || [];
        const existingIdx = msg.reactions.findIndex(r => String(r.user_id) === String(userId));
        let isAdded = false;
        if (existingIdx > -1) {
            if (msg.reactions[existingIdx].emoji === emoji) {
                msg.reactions.splice(existingIdx, 1);
            } else {
                msg.reactions[existingIdx].emoji = emoji;
                isAdded = true;
            }
        } else {
            msg.reactions.push({ user_id: userId, emoji });
            isAdded = true;
        }

        if (isAdded && String(userId) !== String(msg.from_user)) {
            msg.reactions_seen = false;
        }

        await msg.save();
        io.emit("message_reacted", { msgId: req.params.id, reactions: msg.reactions, to_user: msg.to_user, from_user: msg.from_user });

        // Notify the other user if a reaction was added or changed
        if (isAdded) {
            const reactingUser = await User.findById(userId).select("anonymous_name");
            const senderName = reactingUser ? reactingUser.anonymous_name : "Someone";
            const targetUser = String(msg.from_user) === String(userId) ? msg.to_user : msg.from_user;

            await createNotification(
                targetUser,
                "reaction",
                `@${senderName} reacted ${emoji} to your message`,
                "chat.html",
                { sender_id: userId }
            );
        }

        res.json(msg);
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// Unsend Group Message
app.delete("/group/unsend/:id", authUser, async (req, res) => {
    try {
        const msg = await GroupMessage.findById(req.params.id);
        if (!msg) return res.status(404).json({ message: "Message not found" });
        if (String(msg.user_id) !== String(req.user.id)) {
            return res.status(403).json({ message: "Unauthorized deletion" });
        }
        await GroupMessage.findByIdAndDelete(req.params.id);
        io.emit("group_message_deleted", { msgId: req.params.id, group: msg.group });
        res.json({ message: "Message unsent successfully" });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// React to Group Message
app.post("/group/react/:id", authUser, async (req, res) => {
    try {
        const { emoji } = req.body;
        const userId = req.user.id;
        const msg = await GroupMessage.findById(req.params.id);
        if (!msg) return res.status(404).json({ message: "Message not found" });

        msg.reactions = msg.reactions || [];
        const existingIdx = msg.reactions.findIndex(r => String(r.user_id) === String(userId));
        let isAdded = false;
        if (existingIdx > -1) {
            if (msg.reactions[existingIdx].emoji === emoji) {
                msg.reactions.splice(existingIdx, 1);
            } else {
                msg.reactions[existingIdx].emoji = emoji;
                isAdded = true;
            }
        } else {
            msg.reactions.push({ user_id: userId, emoji });
            isAdded = true;
        }

        await msg.save();
        io.emit("group_message_reacted", { msgId: req.params.id, reactions: msg.reactions, group: msg.group });

        // Notify group message sender if someone else reacted to their message
        if (isAdded && String(msg.user_id) !== String(userId)) {
            const reactingUser = await User.findById(userId).select("anonymous_name");
            const senderName = reactingUser ? reactingUser.anonymous_name : "Someone";

            await createNotification(
                msg.user_id,
                "reaction",
                `@${senderName} reacted ${emoji} to your group message`,
                "groups.html",
                { group_id: msg.group }
            );
        }

        res.json(msg);
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

/* ══════════════════════════════════════════════════════════════
   SOCKET.IO — Real-time Events
   ══════════════════════════════════════════════════════════════ */

io.on("connection", (socket) => {

    // Register user for real-time delivery
    socket.on("register_user", (userId) => {
        onlineUsers[userId] = socket.id;
        socket.broadcast.emit("user_online", userId);
    });

    // Send private message
    socket.on("send_message", async (data) => {
        try {
            const msg = await Message.create({
                from_user: data.from_user,
                to_user: data.to_user,
                sender: data.sender,
                message: data.message,
                image: data.image || null,
                fileUrl: data.fileUrl || null,
                fileType: data.fileType || null,
                fileName: data.fileName || null,
                fileSize: data.fileSize || null
            });

            const receiverSocket = onlineUsers[data.to_user];
            if (receiverSocket) {
                console.log(`📤 Delivering message: ${data.from_user} → ${data.to_user}`);
                io.to(receiverSocket).emit("receive_message", {
                    ...data,
                    _id: msg._id,
                    seen: false,
                    created_at: msg.created_at
                });
            } else {
                console.log(`📴 Receiver offline: ${data.to_user}`);
            }

            // Create notification for the receiver
            await createNotification(
                data.to_user,
                "message",
                `@${data.sender} sent you a message`,
                "chat.html",
                { sender_id: data.from_user }
            );

            // Confirm to sender with DB _id (for seen tracking)
            socket.emit("message_sent", {
                tempId: data.tempId,
                _id: msg._id,
                created_at: msg.created_at
            });

        } catch (err) {
            console.error("Socket send_message error:", err);
        }
    });

    // Edit message
    socket.on("edit_message", async (data) => {
        try {
            const { messageId, newContent, userId } = data;
            const msg = await Message.findById(messageId);
            if (!msg || msg.from_user !== userId) return;

            msg.message = newContent;
            msg.edited = true;
            msg.edited_at = new Date();
            await msg.save();

            // Broadcast to both
            io.to(onlineUsers[msg.from_user]).emit("message_edited", { messageId, newContent });
            io.to(onlineUsers[msg.to_user]).emit("message_edited", { messageId, newContent });
        } catch (err) { console.error(err); }
    });

    // Delete message
    socket.on("delete_message", async (data) => {
        try {
            const { messageId, userId } = data;
            const msg = await Message.findById(messageId);
            if (!msg || msg.from_user !== userId) return;

            const from = msg.from_user;
            const to = msg.to_user;
            await Message.findByIdAndDelete(messageId);

            // Broadcast to both
            io.to(onlineUsers[from]).emit("message_deleted", { messageId });
            io.to(onlineUsers[to]).emit("message_deleted", { messageId });
        } catch (err) { console.error(err); }
    });


    // Typing indicator
    socket.on("typing", (data) => {
        const recv = onlineUsers[data.to];
        if (recv) io.to(recv).emit("typing", { from: data.from });
    });

    socket.on("stop_typing", (data) => {
        const recv = onlineUsers[data.to];
        if (recv) io.to(recv).emit("stop_typing", { from: data.from });
    });

    // Mark messages as seen via socket
    socket.on("mark_seen", async (data) => {
        try {
            await Message.updateMany(
                { from_user: data.from, to_user: data.to, seen: false },
                { seen: true }
            );
            const senderSocket = onlineUsers[data.from];
            if (senderSocket) {
                io.to(senderSocket).emit("messages_seen", {
                    from: data.from,
                    to: data.to
                });
            }
        } catch (err) {
            console.error("mark_seen error:", err);
        }
    });

    // Group chat — join a channel room
    socket.on("join_group", (group) => {
        socket.join(group);
        console.log(`👥 Socket ${socket.id} joined group: ${group}`);
    });

    socket.on("leave_group", (group) => {
        socket.leave(group);
        console.log(`👥 Socket ${socket.id} left group: ${group}`);
    });

    // Group chat — save to DB then broadcast to everyone in the room
    socket.on("group_message", async (data) => {
        try {
            const userObj = await User.findById(data.userId).select("profile_picture");
            const saved = await GroupMessage.create({
                group: data.group,
                user_id: data.userId,
                user: data.user,
                profile_picture: userObj ? userObj.profile_picture : null,
                message: data.message,
                file: data.file || null,
                fileType: data.fileType || null
            });
            // Broadcast to ALL members of the room (including sender)
            io.to(data.group).emit("group_message", {
                _id: saved._id,
                group: saved.group,
                userId: saved.user_id,
                user: saved.user,
                profile_picture: saved.profile_picture,
                message: saved.message,
                file: saved.file,
                fileType: saved.fileType,
                created_at: saved.created_at
            });
        } catch (err) {
            console.error("group_message save error:", err.message);
            io.to(data.group).emit("group_message", { ...data, created_at: new Date() });
        }
    });

    // Disconnect cleanup
    socket.on("disconnect", () => {
        for (let user in onlineUsers) {
            if (onlineUsers[user] === socket.id) {
                socket.broadcast.emit("user_offline", user);
                delete onlineUsers[user];
                break;
            }
        }
    });
});

/* ─── START SERVER ──────────────────────────────────────────── */

/* ─── MULTER ERROR HANDLER (must be AFTER routes) ──────────── */
app.use((err, req, res, next) => {
    if (err.name === "MulterError") {
        return res.status(400).json({ message: "File upload error: " + err.message });
    }
    if (err.message && err.message.includes("Only image")) {
        return res.status(400).json({ message: err.message });
    }
    console.error("Unhandled error:", err);
    res.status(500).json({ message: "An unexpected error occurred" });
});

/* ─── SMART EVENTS SYSTEM ──────────────────────────────────── */

// Get all events with filtering
app.get("/api/events", async (req, res) => {
    try {
        const { category, priority, search } = req.query;
        let query = {};
        if (category && category !== 'All') query.category = category;
        if (priority) query.priority = priority;
        if (search) {
            query.$or = [
                { title: { $regex: search, $options: 'i' } },
                { description: { $regex: search, $options: 'i' } }
            ];
        }

        const events = await Event.find(query).sort({ date: 1 });
        res.json(events);
    } catch (err) {
        res.status(500).json({ message: "Error fetching events" });
    }
});

// Get single event
app.get("/api/events/:id", async (req, res) => {
    try {
        const event = await Event.findByIdAndUpdate(req.params.id, { $inc: { views: 1 } }, { new: true });
        res.json(event);
    } catch (err) {
        res.status(404).json({ message: "Event not found" });
    }
});

// Create event (Admin)
app.post("/api/events/create", authAdmin, eventUpload.fields([
    { name: 'banner', maxCount: 1 },
    { name: 'media', maxCount: 10 },
    { name: 'pdf', maxCount: 1 }
]), async (req, res) => {
    try {
        const allowedCategories = ['Technical', 'Cultural', 'Sports', 'Workshops', 'Hackathons', 'Seminars', 'Emergency Notices'];
        const allowedPriorities = ['Normal', 'Important', 'Critical'];
        const data = {
            title: escapeHtml(req.body.title),
            description: escapeHtml(req.body.description),
            date: req.body.date,
            location: escapeHtml(req.body.location),
            category: req.body.category,
            priority: req.body.priority || "Normal",
            registrationLink: req.body.registrationLink || ""
        };

        if (!data.title || !data.description || !data.date || !data.location) {
            return res.status(400).json({ message: "Title, description, date, and location are required" });
        }
        if (!allowedCategories.includes(data.category)) {
            return res.status(400).json({ message: "Invalid event category" });
        }
        if (!allowedPriorities.includes(data.priority)) {
            return res.status(400).json({ message: "Invalid event priority" });
        }
        if (data.registrationLink && !/^https?:\/\//i.test(data.registrationLink)) {
            return res.status(400).json({ message: "Registration link must start with http:// or https://" });
        }

        if (req.files && req.files['banner']) data.banner = req.files['banner'][0].filename;
        if (req.files && req.files['pdf']) data.pdf = req.files['pdf'][0].filename;
        if (req.files && req.files['media']) {
            data.media = req.files['media'].map(f => f.filename);
        }

        const event = await Event.create(data);

        // Notify all users in real-time via Socket.io
        io.emit("new_event", {
            id: event._id,
            title: event.title,
            category: event.category,
            priority: event.priority
        });

        // Create persistent notifications for all users
        const users = await User.find({}, '_id');
        const notifs = users.map(u => ({
            user_id: u._id,
            type: 'event',
            message: `New ${event.category} Event: ${event.title}`,
            link: `events.html?id=${event._id}`
        }));
        if (notifs.length > 0) await Notification.insertMany(notifs);

        res.json({ message: "Smart Event Published!", event });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// Delete Event (Admin)
app.delete("/api/events/:id", authAdmin, async (req, res) => {
    try {
        await Event.findByIdAndDelete(req.params.id);
        res.json({ message: "Event permanently removed" });
    } catch (err) {
        res.status(500).json({ message: "Error deleting event" });
    }
});

// Like/Bookmark/Register
app.post("/api/events/:id/:action", authUser, async (req, res) => {
    const { id, action } = req.params;
    const userId = req.user.id;
    try {
        const event = await Event.findById(id);
        if (!event) return res.status(404).json({ message: "Event not found" });

        let collection;
        if (action === 'like') collection = event.likes;
        else if (action === 'bookmark') collection = event.bookmarks;
        else if (action === 'register') collection = event.registrations;
        else return res.status(400).json({ message: "Invalid action" });

        const index = collection.indexOf(userId);
        if (index === -1) collection.push(userId);
        else collection.splice(index, 1);

        await event.save();
        res.json({
            message: `${action} updated`,
            count: collection.length,
            active: index === -1
        });
    } catch (err) {
        res.status(500).json({ message: "Action failed" });
    }
});

// Analytics (Admin)
app.get("/api/events/stats", authAdmin, async (req, res) => {
    try {
        const stats = await Event.find().select("title views likes bookmarks registrations category priority created_at");
        res.json(stats);
    } catch (err) {
        res.status(500).json({ message: "Analytics failed" });
    }
});

/* ─── CAMPUS HUB ROUTES ─────────────────────────────────────── */

const DEFAULT_HUB_DATA = {
    trends: [
        { tag: "#HostelWifi", count: "124 posts" },
        { tag: "#CanteenFood", count: "98 posts" },
        { tag: "#Calculus2", count: "87 posts" },
        { tag: "#GymPartner", count: "42 posts" }
    ],
    lost: [
        { title: "🔑 Keys found in Room 204", time: "2h ago" },
        { title: "🎧 AirPods case lost in library", time: "4h ago" },
        { title: "🎒 Blue bag found at canteen", time: "Yesterday" }
    ],
    study: [
        { title: "💻 Web Dev project partner", count: "2/3 joined" },
        { title: "📐 Calculus study room 3B", count: "4 slots left" },
        { title: "🧪 Chem Lab partner needed", count: "Urgent" }
    ]
};

app.get("/api/campus-hub", authUser, async (req, res) => {
    try {
        let hub = await CampusHub.findOne();
        if (!hub) {
            hub = await CampusHub.create(DEFAULT_HUB_DATA);
            console.log("✅ Seeded default Campus Hub data");
        }
        res.json(hub);
    } catch (err) {
        res.status(500).json({ message: "Failed to fetch Campus Hub data" });
    }
});

app.put("/api/campus-hub", authAdmin, async (req, res) => {
    try {
        const { trends, lost, study } = req.body;

        let hub = await CampusHub.findOne();
        if (!hub) {
            hub = new CampusHub();
        }

        if (trends !== undefined) hub.trends = trends;
        if (lost !== undefined) hub.lost = lost;
        if (study !== undefined) hub.study = study;

        await hub.save();

        // Broadcast real-time update to all connected sockets
        io.emit("campus_hub_update", hub);
        console.log("📢 Broadcasted Campus Hub real-time update");

        res.json(hub);
    } catch (err) {
        res.status(500).json({ message: "Failed to update Campus Hub data" });
    }
});

/* ─── PROCESS-LEVEL CRASH GUARDS ───────────────────────────── */
process.on("uncaughtException", (err) => {
    console.error("\n⚡ Uncaught Exception:", err.message);
    // Don't exit — keep the server running
});

process.on("unhandledRejection", (reason) => {
    console.error("\n⚡ Unhandled Rejection:", reason);
    // Don't exit — keep the server running
});

/* ─── START SERVER ──────────────────────────────────────────── */
const PORT = process.env.PORT || 5000;
server.listen(PORT, "0.0.0.0", () => {
    console.log(`\n🚀 UniConnect running → http://localhost:${PORT}`);
    console.log(`   Frontend:  http://localhost:${PORT}/index.html`);
    console.log(`   Admin:     http://localhost:${PORT}/admin.html\n`);
});

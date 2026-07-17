const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({
    name:                String,
    email:               { type: String, unique: true, sparse: true },
  
    password:            String,
    anonymous_name:      { type: String, unique: true, sparse: true },
    bio:                 { type: String, default: "" },
    profile_picture:     { type: String, default: null },
    id_card_image:       String,
    verified:            { type: Boolean, default: false },
    verification_status: { type: String, default: "pending" }, // pending / approved / rejected
    two_factor_enabled:  { type: Boolean, default: false }
});

module.exports = mongoose.model("User", userSchema);
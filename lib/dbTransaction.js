const db = require("./db");

module.exports = function transaction(work) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = work();
    if (result && typeof result.then === "function") throw new TypeError("SQLite transactions must be synchronous.");
    db.exec("COMMIT");
    return result;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
};

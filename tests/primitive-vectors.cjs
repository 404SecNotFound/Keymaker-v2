// Read the published pack independently of the implementation under test.
// Shared by browser tests and the successful worker stubs in Node tests.
const pack = require("../docs/vectors/primitives.json");
const ids = pack.vectors
  .filter(v => v.erratum === undefined && v.typescript !== false)
  .map(v => v.id);
if (!ids.length || new Set(ids).size !== ids.length) throw Error("Expected unique primitive vector IDs");
module.exports = ids;

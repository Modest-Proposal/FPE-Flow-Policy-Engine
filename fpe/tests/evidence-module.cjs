// Run with node fpe/tests/evidence-module.cjs.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname,
    '../luci/root/www/luci-static/resources/fpe/evidence.js'), 'utf8');
class LuCIClass {
    static extend(methods) {
        class Module extends this {}
        Object.assign(Module.prototype, methods);
        return Module;
    }
}
const factory = new Function('baseclass', 'rpc', 'poll', source);
const Module = factory(LuCIClass, {declare: () => () => {}}, {});
assert.equal(typeof Module, 'function', 'LuCI module factories must return a constructor');
assert.ok(Module.prototype instanceof LuCIClass);
assert.equal(typeof new Module().render, 'function');
console.log('Live Flows evidence module satisfies the LuCI constructor contract.');

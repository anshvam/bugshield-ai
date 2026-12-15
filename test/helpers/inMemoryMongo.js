const crypto = require("crypto");

function getNestedValue(obj, dottedPath) {
    return dottedPath.split(".").reduce((acc, part) => (acc == null ? undefined : acc[part]), obj);
}

function cloneDoc(doc) {
    return doc ? structuredClone(doc) : null;
}

function resolveExprOperand(operand, doc) {
    if (typeof operand === "string" && operand.startsWith("$")) {
        return getNestedValue(doc, operand.slice(1));
    }
    if (operand && typeof operand === "object" && !Array.isArray(operand)) {
        return evalExprSafe(operand, doc);
    }
    return operand;
}

function evalExprSafe(expr, doc) {
    if (!expr || typeof expr !== "object") return resolveExprOperand(expr, doc);
    if ("$lt" in expr) {
        const [a, b] = expr.$lt;
        return resolveExprOperand(a, doc) < resolveExprOperand(b, doc);
    }
    if ("$add" in expr) {
        return expr.$add.reduce((sum, item) => sum + Number(resolveExprOperand(item, doc) || 0), 0);
    }
    if ("$size" in expr) {
        const val = resolveExprOperand(expr.$size, doc);
        return Array.isArray(val) ? val.length : 0;
    }
    if ("$ifNull" in expr) {
        const [valExpr, fallbackExpr] = expr.$ifNull;
        const val = resolveExprOperand(valExpr, doc);
        return val === undefined || val === null ? resolveExprOperand(fallbackExpr, doc) : val;
    }
    return expr;
}

function matchesFilter(doc, filter = {}) {
    for (const [key, cond] of Object.entries(filter)) {
        if (key === "$expr") {
            if (!evalExprSafe(cond, doc)) return false;
            continue;
        }

        const val = getNestedValue(doc, key);
        if (cond && typeof cond === "object" && !Array.isArray(cond) && !(cond instanceof Date)) {
            if ("$in" in cond) {
                if (!cond.$in.some(item => String(item) === String(val))) return false;
                continue;
            }
            if ("$lt" in cond) {
                if (!(val < cond.$lt)) return false;
                continue;
            }
            if ("$lte" in cond) {
                if (!(val <= cond.$lte)) return false;
                continue;
            }
            if ("$gt" in cond) {
                if (!(val > cond.$gt)) return false;
                continue;
            }
        }

        if (key.includes(".")) {
            const [arrKey, propKey] = key.split(".");
            const arr = doc[arrKey];
            if (Array.isArray(arr)) {
                if (!arr.some(item => item && String(item[propKey]) === String(cond))) {
                    return false;
                }
                continue;
            }
        }

        if (val instanceof Date && cond instanceof Date) {
            if (val.getTime() !== cond.getTime()) return false;
        } else if (String(val) !== String(cond)) {
            if (val !== cond) return false;
        }
    }
    return true;
}

function applyUpdate(doc, update, isInsert = false) {
    if (isInsert && update.$setOnInsert) {
        for (const [k, v] of Object.entries(update.$setOnInsert)) {
            doc[k] = structuredClone(v);
        }
    }
    if (update.$set) {
        for (const [k, v] of Object.entries(update.$set)) {
            doc[k] = structuredClone(v);
        }
    }
    if (update.$inc) {
        for (const [k, delta] of Object.entries(update.$inc)) {
            doc[k] = (Number(doc[k]) || 0) + Number(delta);
        }
    }
    if (update.$push) {
        for (const [k, item] of Object.entries(update.$push)) {
            if (!Array.isArray(doc[k])) doc[k] = [];
            doc[k].push(structuredClone(item));
        }
    }
    if (update.$pull) {
        for (const [k, criteria] of Object.entries(update.$pull)) {
            if (!Array.isArray(doc[k])) continue;
            doc[k] = doc[k].filter(entry => !matchesFilter(entry, criteria));
        }
    }
    return doc;
}

function projectDoc(doc, projection) {
    if (!projection || Object.keys(projection).length === 0) {
        return cloneDoc(doc);
    }
    const keys = Object.keys(projection);
    const hasInclusion = keys.some(k => projection[k] === 1 && k !== "_id");
    if (hasInclusion) {
        const out = {};
        if (projection._id !== 0 && "_id" in doc) {
            out._id = doc._id;
        }
        for (const k of keys) {
            if (projection[k] === 1 && k in doc) {
                out[k] = structuredClone(doc[k]);
            }
        }
        return out;
    }

    const out = cloneDoc(doc);
    for (const k of keys) {
        if (projection[k] === 0) {
            delete out[k];
        }
    }
    return out;
}

class InMemoryCollection {
    constructor(name) {
        this.name = name;
        this.docs = [];
        this.indexes = [];
    }

    async createIndex(keys, options = {}) {
        this.indexes.push({ keys, options });
        return "ok";
    }

    async findOne(filter = {}, options = {}) {
        const found = this.docs.find(d => matchesFilter(d, filter));
        return found ? projectDoc(found, options.projection) : null;
    }

    async insertOne(doc) {
        const copy = { _id: doc._id || crypto.randomUUID(), ...structuredClone(doc) };
        this.docs.push(copy);
        return { acknowledged: true, insertedId: copy._id };
    }

    async updateOne(filter, update) {
        const found = this.docs.find(d => matchesFilter(d, filter));
        if (!found) return { matchedCount: 0, modifiedCount: 0 };
        applyUpdate(found, update, false);
        return { matchedCount: 1, modifiedCount: 1 };
    }

    async findOneAndUpdate(filter, update, options = {}) {
        let found = this.docs.find(d => matchesFilter(d, filter));
        if (!found) {
            if (!options.upsert) return null;
            found = { _id: crypto.randomUUID() };
            for (const [k, v] of Object.entries(filter)) {
                if (!k.startsWith("$")) found[k] = structuredClone(v);
            }
            applyUpdate(found, update, true);
            this.docs.push(found);
            return cloneDoc(found);
        }
        applyUpdate(found, update, false);
        return cloneDoc(found);
    }

    async deleteOne(filter) {
        const idx = this.docs.findIndex(d => matchesFilter(d, filter));
        if (idx === -1) return { deletedCount: 0 };
        this.docs.splice(idx, 1);
        return { deletedCount: 1 };
    }

    async deleteMany(filter) {
        const before = this.docs.length;
        this.docs = this.docs.filter(d => !matchesFilter(d, filter));
        return { deletedCount: before - this.docs.length };
    }

    find(filter = {}, options = {}) {
        let items = this.docs.filter(d => matchesFilter(d, filter));
        let sortSpec = null;
        let skipN = 0;
        let limitN = Infinity;

        const cursor = {
            sort(spec) {
                sortSpec = spec;
                return cursor;
            },
            skip(n) {
                skipN = n;
                return cursor;
            },
            limit(n) {
                limitN = n;
                return cursor;
            },
            async toArray() {
                let result = [...items];
                if (sortSpec) {
                    const [[field, dir]] = Object.entries(sortSpec);
                    result.sort((a, b) => {
                        const va = a[field];
                        const vb = b[field];
                        if (va === vb) return 0;
                        return (va < vb ? -1 : 1) * (dir >= 0 ? 1 : -1);
                    });
                }
                result = result.slice(skipN, Number.isFinite(limitN) ? skipN + limitN : undefined);
                return result.map(d => projectDoc(d, options.projection));
            }
        };
        return cursor;
    }
}

function createInMemoryMongoDb() {
    const collections = new Map();
    return {
        collection(name) {
            if (!collections.has(name)) {
                collections.set(name, new InMemoryCollection(name));
            }
            return collections.get(name);
        },
        reset() {
            collections.clear();
        }
    };
}

module.exports = { createInMemoryMongoDb };

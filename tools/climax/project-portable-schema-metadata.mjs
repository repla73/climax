// Build-time only. Project private Ajv metadata, never validation predicates.
import ts from 'typescript';

export function projectPortableSchemaMetadata(source) {
  const tree = ts.createSourceFile('portable.mjs', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  if (tree.parseDiagnostics.length) throw Error('Invalid standalone validator source');
  const schemas = new Map();
  let ownPropertyHelper;
  for (const statement of tree.statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
      if (declaration.initializer.getText(tree) === 'Object.prototype.hasOwnProperty') ownPropertyHelper = declaration.name.text;
      if (!/^schema\d+$/.test(declaration.name.text)) continue;
      if (statement.modifiers?.length || !(statement.declarationList.flags & ts.NodeFlags.Const)) throw Error('Schema metadata must be private const');
      const original = JSON.parse(declaration.initializer.getText(tree));
      schemas.set(declaration.name.text, {declaration, original, reads: [], projected: Object.create(null)});
    }
  }
  if (!schemas.size || !ownPropertyHelper) throw Error('Standalone metadata pattern changed');
  function visit(node) {
    if (ts.isIdentifier(node) && /^schema\d+$/.test(node.text)) {
      const schema = schemas.get(node.text);
      if (!schema) throw Error('Unknown schema metadata identifier');
      if (node === schema.declaration.name) return;
      let access = node;
      const path = [];
      while (true) {
        const parent = access.parent;
        if (ts.isPropertyAccessExpression(parent) && parent.expression === access) {
          path.push(parent.name.text); access = parent;
        } else if (ts.isElementAccessExpression(parent) && parent.expression === access && parent.argumentExpression && ts.isNumericLiteral(parent.argumentExpression)) {
          path.push(Number(parent.argumentExpression.text)); access = parent;
        } else break;
      }
      const parent = access.parent;
      let kind;
      if (ts.isCallExpression(parent) && parent.arguments[0] === access && parent.arguments.length === 2 && parent.expression.getText(tree) === ownPropertyHelper + '.call') kind = 'ownKeys';
      else if (ts.isPropertyAssignment(parent) && parent.initializer === access && parent.name.getText(tree) === 'allowedValues' && path.at(-1) === 'enum') kind = 'value';
      else throw Error('Unrecognized private schema use: ' + access.getText(tree));
      let value = schema.original;
      for (const key of path) {
        if (value === null || !Object.hasOwn(value, key)) throw Error('Missing metadata path');
        value = value[key];
      }
      if (!path.length || (kind === 'ownKeys' && (!value || Array.isArray(value) || typeof value !== 'object')) || (kind === 'value' && !Array.isArray(value))) throw Error('Unexpected metadata value');
      schema.reads.push({path, kind});
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  const edits = [];
  const audit = [];
  for (const [name, schema] of schemas) {
    // Key-only containers first, then exact escaping values. No array or enum
    // value returned through errors is shortened, pooled, copied, or rewritten.
    for (const read of [...schema.reads].sort((a, b) => (a.kind === 'value') - (b.kind === 'value') || a.path.length - b.path.length)) {
      let original = schema.original, projected = schema.projected;
      for (let i = 0; i < read.path.length; i++) {
        const key = read.path[i]; original = original[key];
        if (i === read.path.length - 1) {
          projected[key] = read.kind === 'value' ? original : Object.fromEntries(Object.keys(original).map(key => [key, null]));
        } else {
          if (projected[key] === null || typeof projected[key] !== 'object') projected[key] = Array.isArray(original) ? [] : Object.create(null);
          projected = projected[key];
        }
      }
    }
    const json = JSON.stringify(schema.projected);
    edits.push({start: schema.declaration.initializer.getStart(tree), end: schema.declaration.initializer.end, text: json});
    audit.push({name, reads: schema.reads, originalBytes: Buffer.byteLength(JSON.stringify(schema.original)), projectedBytes: Buffer.byteLength(json)});
  }
  for (const edit of edits.sort((a, b) => b.start - a.start)) source = source.slice(0, edit.start) + edit.text + source.slice(edit.end);
  return {source, audit};
}

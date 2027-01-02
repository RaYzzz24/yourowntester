/** A DynamoDB table that lives in memory, for the tests and the local preview. */
export function sampleTable() {
  const items = new Map();
  const at = ({ pk, sk }) => `${pk.S}|${sk.S}`;
  const answers = {
    PutItem: ({ Item }) => { items.set(at(Item), Item); return {}; },
    GetItem: ({ Key }) => ({ Item: items.get(at(Key)) }),
    Query: ({ ExpressionAttributeValues: { ':p': p } }) => ({ Items: [...items.values()].filter((i) => i.pk.S === p.S) }),
  };
  return { items, send: async (command) => answers[command.constructor.name.replace(/Command$/, '')](command.input) };
}

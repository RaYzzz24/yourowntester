import { DynamoDBClient, GetItemCommand, PutItemCommand, QueryCommand } from '@aws-sdk/client-dynamodb';
import { gunzipSync, gzipSync } from 'node:zlib';

// The short project entries share one key, so listing them does not read every report.
const keyOf = (id, name) => (name === 'project' ? { pk: { S: 'project' }, sk: { S: id } } : { pk: { S: id }, sk: { S: name } });

/** Keeps reports in DynamoDB, in the shape lib/store.js expects. */
export class Table {
  constructor(TableName, client = new DynamoDBClient({})) { Object.assign(this, { TableName, client }); }

  // shortcut: one item holds at most 400 KB, about ten thousand packed findings, move the body to S3 if an account ever has more.
  async write(id, name, value) {
    await this.client.send(new PutItemCommand({ TableName: this.TableName, Item: { ...keyOf(id, name), body: { B: gzipSync(JSON.stringify(value)) } } }));
  }
  async read(id, name) {
    const { Item } = await this.client.send(new GetItemCommand({ TableName: this.TableName, Key: keyOf(id, name), ConsistentRead: true }));
    return Item ? JSON.parse(gunzipSync(Item.body.B)) : null;
  }
  async ids() {
    const { Items = [] } = await this.client.send(new QueryCommand({ TableName: this.TableName, KeyConditionExpression: 'pk = :p', ExpressionAttributeValues: { ':p': { S: 'project' } } }));
    return Items.map((i) => i.sk.S);
  }
}

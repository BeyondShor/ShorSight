import { createHmac, createSign } from 'node:crypto';

export const mac = (key: Buffer, body: string) => createHmac('sha256', key).update(body).digest('hex');
export const sign = (key: string, body: string) => createSign('RSA-SHA1').update(body).sign(key, 'base64');

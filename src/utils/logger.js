import pino from 'pino';
import { config } from '../config.js';

const transport = config.env === 'development'
  ? { target: 'pino-pretty', options: { colorize: true, translateTime: 'SYS:HH:MM:ss', ignore: 'pid,hostname,service' } }
  : undefined;

export const logger = pino({
  level: config.log.level,
  transport,
  base: { service: 'sao-qr-backend' },
  redact: ['password', 'password_hash', 'token', '*.password', '*.token', 'authorization', 'access_token', 'refresh_token'],
});

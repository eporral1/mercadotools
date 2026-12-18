import express from 'express';
import dotenv from 'dotenv';
import { apiRouter } from './routes.js';
import { accounts, callback } from './accounts.js';

dotenv.config();

export const app = express();

// Middleware for JSON & URL-encoded bodies
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use('/api', accounts);
app.get(['/auth/callback','/api/auth/callback'],callback);
app.get(['/auth/mercadolibre','/api/auth/mercadolibre'],(_req,res)=>res.redirect('/admin'));
app.use('/api', apiRouter);
export default app;

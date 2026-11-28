import express from 'express';
import greetRouter from './routes/greet.js';

const app = express();
app.use(express.json());
app.use('/api', greetRouter);
app.use(express.static('public'));

app.listen(3000);

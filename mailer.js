require('dotenv').config();
const nodemailer = require('nodemailer');

function getTransporter() {
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE || 'false') === 'true',
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}

async function sendPrizeClaimEmail(payload) {
  const transporter = getTransporter();
  if (!transporter) return { skipped: true, reason: 'SMTP не настроен' };

  const to = process.env.ADMIN_NOTIFY_EMAIL || 'alexzfedernant@gmail.com';
  const from = process.env.EMAIL_FROM || process.env.SMTP_USER;

  const html = `
    <h2>Новая заявка на выдачу приза</h2>
    <p><b>Nick_Name:</b> ${payload.nickname}</p>
    <p><b>Сервер:</b> ${payload.server}</p>
    <p><b>Реальное имя:</b> ${payload.realname}</p>
    <p><b>Приз:</b> ${payload.prizeName}</p>
    <p><b>Картинка:</b> <a href="${payload.prizeImage}">${payload.prizeImage}</a></p>
    <p>Фан-проект, без реальных денег.</p>
  `;

  await transporter.sendMail({ from, to, subject: 'Black Russia: новая заявка на приз', html });
  return { sent: true };
}

async function sendEmailVerificationCode(payload) {
  if (process.env.RESEND_API_KEY) {
    const from = process.env.RESEND_FROM || process.env.EMAIL_FROM || 'no-reply@example.com';
    const body = {
      from,
      to: [payload.email],
      subject: 'Код подтверждения Black Russia',
      html: `
        <h2>Подтверждение почты Black Russia</h2>
        <p>Ваш код подтверждения:</p>
        <p style="font-size:28px;font-weight:700;letter-spacing:3px;">${payload.code}</p>
        <p>Код действителен 15 минут.</p>
      `
    };
    try {
      const resp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(body)
      });
      if (resp.ok) return { sent: true, provider: 'resend' };
      return { sent: false, provider: 'resend', status: resp.status };
    } catch (_e) {
      return { sent: false, provider: 'resend' };
    }
  }

  const transporter = getTransporter();
  if (!transporter) return { skipped: true, reason: 'SMTP не настроен' };

  const to = payload.email;
  const from = process.env.EMAIL_FROM || process.env.SMTP_USER;
  const html = `
    <h2>Подтверждение почты Black Russia</h2>
    <p>Ваш код подтверждения:</p>
    <p style="font-size:28px;font-weight:700;letter-spacing:3px;">${payload.code}</p>
    <p>Код действителен 15 минут.</p>
  `;

  await transporter.sendMail({ from, to, subject: 'Код подтверждения Black Russia', html });
  return { sent: true, provider: 'smtp' };
}

module.exports = { sendPrizeClaimEmail, sendEmailVerificationCode };

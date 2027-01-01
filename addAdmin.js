const mysql = require('mysql');
const bcrypt = require('bcrypt');
const config = require('./config');

const { ADMIN_NAME, ADMIN_ID_NUMBER, ADMIN_EMAIL, ADMIN_PHONE, ADMIN_GENDER, ADMIN_PASSWORD } = process.env;
if (!ADMIN_NAME || !ADMIN_ID_NUMBER || !ADMIN_EMAIL || !ADMIN_PHONE || !ADMIN_PASSWORD) {
  console.error('Fill in the ADMIN_ lines in .env first. See .env.example.');
  process.exit(1);
}

const db = mysql.createConnection(config.db);

db.connect(err => {
  if (err) throw err;
  console.log('Connected');
});

async function addAdmin() {
  const name = ADMIN_NAME;
  const id_number = ADMIN_ID_NUMBER;
  const email = ADMIN_EMAIL;
  const phone = ADMIN_PHONE;
  const gender = ADMIN_GENDER || 'female';
  const password = ADMIN_PASSWORD;
  const permissions = 'all';

  const hashedPassword = await bcrypt.hash(password, 10);

  db.query(
    'INSERT INTO users (name, id_number, email, password, phone, gender, role, must_change_password) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [name, id_number, email, hashedPassword, phone, gender, 'admin', false],
    (err, result) => {
      if (err) throw err;
      const userId = result.insertId;

      db.query(
        'INSERT INTO admins (user_id, permissions) VALUES (?, ?)',
        [userId, permissions],
        (err2) => {
          if (err2) throw err2;
          console.log('Admin added successfully');
          db.end();
        }
      );
    }
  );
}

addAdmin();

CREATE TABLE rooms (id INTEGER PRIMARY KEY, name TEXT NOT NULL, price INTEGER NOT NULL);
CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password_hash TEXT, role TEXT DEFAULT 'guest');
CREATE TABLE bookings (id INTEGER PRIMARY KEY, user_id INTEGER, room_id INTEGER, guest_email TEXT, nights INTEGER, total INTEGER, paid INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX idx_bookings_user ON bookings(user_id);

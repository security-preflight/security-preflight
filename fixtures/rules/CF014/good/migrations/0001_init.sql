CREATE TABLE bookings (id INTEGER PRIMARY KEY, email TEXT, created_at TEXT);
CREATE INDEX idx_bookings_email ON bookings(email);

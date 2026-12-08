fetch('/api/rooms').then((r) => r.json()).then((rooms) => console.log(rooms.length))

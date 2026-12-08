const key = localStorage.getItem('k')
fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer ' + key }, body: '{}' })

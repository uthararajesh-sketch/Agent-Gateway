import json

with open( "config/agent_registry.json",encoding="utf-8") as file:
    agents =json.load(file)
    
print(len(agents))

for agent in agents:
    print (agent["agent_id"],"is owned by ",agent["owner"])
    
REQUIRED_FIELDS= ["owner","agent_id","purpose"]
for agent in agents :
    missing=[]
    for field in REQUIRED_FIELDS:
        if not agent.get(field):
            missing.append(field)

    if missing:
        print("rejected",agent.get(("agent_id"),"(no id)"),"-missing:",missing)
    else:
        print("APPROVED",agent["agent_id"])

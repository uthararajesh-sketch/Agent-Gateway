import json

with open( "config/agent_registry.json",encoding="utf-8") as file:
    agents =json.load(file)
    
print(len(agents))
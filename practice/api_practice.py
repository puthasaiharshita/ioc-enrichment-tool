import requests
url="https://api.ipify.org?format=json"
response = requests.get(url, timeout=10)
print("Status code: ", response.status_code)
data=response.json()
print("Full data: ", data)
print("My public IP: ", data["ip"])
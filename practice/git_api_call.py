import requests
gh = requests.get("https://api.github.com/users/puthasaiharshita", timeout=10)
print("Github Status code: ", gh.status_code)
profile=gh.json()
print("Name: ", profile.get("name"))
print("Public repos: ", profile.get("public_repos"))
print("Followers: ", profile.get("followers"))
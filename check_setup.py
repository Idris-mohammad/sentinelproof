from dotenv import load_dotenv
from google import genai

load_dotenv()
client = genai.Client()  # reads GEMINI_API_KEY

# Which models can your key use?
names = [m.name.replace("models/", "") for m in client.models.list()]
print([n for n in names if "flash" in n])

# One test call. Swap in a name from the list above if this one fails.
MODEL = "gemini-3.5-flash-lite"
r = client.models.generate_content(model=MODEL, contents="Reply with the word OK.")
print(r.text)
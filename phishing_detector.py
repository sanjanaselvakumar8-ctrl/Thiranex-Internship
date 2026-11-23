
import pandas as pd
import re
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, ConfusionMatrixDisplay

# 1. Load dataset
data = pd.read_csv("emails.csv")

# Fill missing email text
data["email_text"] = data["email_text"].fillna("")

# 2. Extract additional email features
suspicious_keywords = [
    "urgent", "verify", "password", "account",
    "click", "suspended", "immediately", "free",
    "prize", "login", "claim", "bank",
    "payment", "confirm", "limited offer"
]

def extract_features(email):
    email = str(email).lower()

    # Count URLs
    url_count = len(re.findall(r"https?://\S+|www\.\S+", email))

    # Count suspicious keywords
    keyword_count = sum(email.count(word) for word in suspicious_keywords)

    # Count exclamation marks
    exclamation_count = email.count("!")

    # Email length
    email_length = len(email)

    return [url_count, keyword_count, exclamation_count, email_length]

# 3. Extract textual features using TF-IDF
vectorizer = TfidfVectorizer(stop_words="english")

X_text = vectorizer.fit_transform(data["email_text"])

# 4. Extract numerical features
X_extra = data["email_text"].apply(extract_features)

X_extra = pd.DataFrame(
    X_extra.tolist(),
    columns=["url_count", "keyword_count", "exclamation_count", "email_length"]
)

# Combine text and numerical features
from scipy.sparse import hstack

X = hstack([X_text, X_extra.values])

# 5. Convert labels
y = data["label"].str.strip().str.capitalize()

# 6. Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.25,
    random_state=42,
    stratify=y
)

# 7. Train ML model
model = LogisticRegression(max_iter=1000)
model.fit(X_train, y_train)

# 8. Evaluate model
y_pred = model.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)

print("===== PHISHING EMAIL DETECTOR =====")
print(f"Accuracy: {accuracy * 100:.2f}%")

# 9. Display confusion matrix
cm = confusion_matrix(y_test, y_pred, labels=["Phishing", "Safe"])

display = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=["Phishing", "Safe"]
)

display.plot(cmap="Blues")
plt.title("Phishing Email Detection - Confusion Matrix")
plt.tight_layout()
plt.show()

# 10. Test a new email
def predict_email(email):
    text_features = vectorizer.transform([email])
    extra_features = extract_features(email)

    extra_features = [extra_features]

    combined_features = hstack([
        text_features,
        extra_features
    ])

    prediction = model.predict(combined_features)[0]
    probability = model.predict_proba(combined_features)[0]

    confidence = max(probability) * 100

    print("\nEmail:", email)
    print("Prediction:", prediction)
    print(f"Model confidence: {confidence:.2f}%")

# Try sample emails
predict_email(
    "URGENT! Your account is suspended. "
    "Verify your password immediately at http://fake-login.com"
)

predict_email(
    "Hello team, the meeting is scheduled for tomorrow at 10 AM."
)

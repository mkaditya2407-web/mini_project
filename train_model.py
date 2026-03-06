import pandas as pd
import pickle

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB

data = pd.read_csv("dataset/sms_phishing.csv")

data['label'] = data['label'].map({
    'ham': 0,
    'spam': 1
})

X = data['message']
y = data['label']

X_train, X_test, y_train, y_test = train_test_split(X, y)

vectorizer = TfidfVectorizer()

X_train_vector = vectorizer.fit_transform(X_train)

model = MultinomialNB()

model.fit(X_train_vector, y_train)

pickle.dump(model, open("model/model.pkl", "wb"))
pickle.dump(vectorizer, open("model/vectorizer.pkl", "wb"))

print("Model trained successfully")

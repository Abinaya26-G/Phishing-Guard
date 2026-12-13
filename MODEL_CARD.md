# Phishing Guard – Model Card

## 1. About the Model

Phishing Guard uses a Machine Learning model to identify suspicious URLs.

The model checks the URL and predicts whether it is:

- Legitimate
- Phishing

It uses a Random Forest classifier.

## 2. Dataset Used

I used the PhiUSIIL Phishing URL dataset for training and testing.

The dataset contains both legitimate and phishing URLs.

- Total records: 235,795
- Training records: 176,421
- Testing records: 58,949

The dataset was divided into training and testing sets using hostname-based grouping to reduce data leakage.

## 3. Features Used

The model checks different parts of a URL.

Some of the features are:

- URL length
- Hostname length
- Number of dots and hyphens
- Number of digits
- HTTPS usage
- Suspicious words
- Number of subdomains
- IP address usage
- Hostname entropy

These features help the model identify patterns commonly found in suspicious URLs.

## 4. Model Performance

The model was tested using the held-out test dataset.

| Metric | Result |
|---|---:|
| Precision | 99.85% |
| Recall | 99.09% |
| F1 Score | 99.47% |

These results show how the model performed on this dataset. They do not guarantee the same performance on new or real-world URLs.

## 5. How It Works

1. The user submits a URL.
2. The application extracts features from the URL.
3. The Machine Learning model analyses those features.
4. The API returns the prediction and confidence.
5. The dashboard displays the result and reasons.

The application does not open or fetch the submitted webpage.

## 6. Limitations

- The model only checks URL text.
- It does not analyse webpage content.
- New phishing URLs may not always be detected.
- Some legitimate URLs may be marked as phishing.
- The prediction is not a guarantee that a website is safe.

## 7. Intended Use

This model is built as part of the Phishing Guard assessment project.

It is intended for learning, testing and demonstrating phishing URL detection.

It should not be used as the only security solution for protecting users.

## 8. Model Information

- Model type: Random Forest Classifier
- Model version: 0.2.0
- Dataset: PhiUSIIL Phishing URL Dataset
- Input: URL string
- Output: Phishing or Legitimate
- Framework: Scikit-learn

---

This model card describes the current version of the Phishing Guard project.
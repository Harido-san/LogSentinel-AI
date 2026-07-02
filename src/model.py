import pandas as pd
import numpy as np
import joblib
import os
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

def get_feature_columns():
    return ['total_attempts', 'total_failures', 'failure_ratio', 'invalid_user_count', 'unique_target_users']

def train_model(features_df, contamination=0.05, random_state=42):
    """
    Trains an Isolation Forest model on the provided features DataFrame.
    """
    if features_df.empty:
        raise ValueError("Cannot train model on empty DataFrame")

    feature_cols = get_feature_columns()
    X = features_df[feature_cols].copy()

    # Standardize features (useful for IsolationForest to treat features somewhat equally)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Initialize model
    model = IsolationForest(n_estimators=100, contamination=contamination, random_state=random_state)
    model.fit(X_scaled)
    
    return model, scaler

def save_model(model, scaler, model_path="models/iso_forest.pkl", scaler_path="models/scaler.pkl"):
    """
    Saves the trained model and scaler to disk.
    """
    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    joblib.dump(model, model_path)
    joblib.dump(scaler, scaler_path)

def load_model(model_path="models/iso_forest.pkl", scaler_path="models/scaler.pkl"):
    """
    Loads the trained model and scaler from disk.
    """
    model = joblib.load(model_path)
    scaler = joblib.load(scaler_path)
    return model, scaler

def detect_anomalies(model, scaler, features_df):
    """
    Scores the data and flags anomalies.
    Returns the DataFrame with added 'anomaly_flag' (-1 for anomaly, 1 for normal) 
    and a normalized 'severity_score' (0 to 1).
    """
    if features_df.empty:
        return features_df

    feature_cols = get_feature_columns()
    X = features_df[feature_cols].copy()
    X_scaled = scaler.transform(X)

    # Predictions: 1 for inliers, -1 for outliers
    preds = model.predict(X_scaled)
    
    # Decision function: lower values mean more anomalous
    scores = model.decision_function(X_scaled)
    
    results = features_df.copy()
    results['anomaly_flag'] = preds
    
    # Normalize the severity score (0 to 1, where 1 is highest severity)
    # We invert the score so higher is more anomalous, then scale it.
    inverted_scores = -scores
    min_score, max_score = inverted_scores.min(), inverted_scores.max()
    
    if max_score > min_score:
        normalized_severity = (inverted_scores - min_score) / (max_score - min_score)
    else:
        normalized_severity = np.zeros_like(inverted_scores)
        
    results['severity_score'] = normalized_severity
    
    # Sort by severity descending
    results.sort_values(by='severity_score', ascending=False, inplace=True)
    
    return results

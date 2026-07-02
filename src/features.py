import pandas as pd
import numpy as np

def engineer_features(df):
    """
    Groups the parsed log DataFrame by 'source_ip' and generates numerical behavioral features.
    """
    if df.empty:
        return pd.DataFrame()

    # Aggregate by source_ip
    features = df.groupby('source_ip').agg(
        total_attempts=('timestamp', 'count'),
        total_failures=('is_failed', 'sum'),
        total_successes=('is_accepted', 'sum'),
        invalid_user_count=('is_invalid_user', 'sum'),
        unique_target_users=('target_user', 'nunique')
    ).reset_index()

    # Calculate derived metrics
    # Using replace to avoid division by zero
    features['failure_ratio'] = features['total_failures'] / features['total_attempts'].replace(0, 1)
    
    # Fill any NaNs
    features.fillna(0, inplace=True)
    
    return features

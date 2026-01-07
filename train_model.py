"""
Generate a mock CatBoost model for prototype/demo
Run this script to create catboost_model.cbm
"""

import numpy as np
from catboost import CatBoostClassifier
from sklearn.model_selection import train_test_split
from imblearn.over_sampling import SMOTE

# Feature names matching our pattern detection layer
FEATURE_NAMES = [
    "amount_log",
    "amount_deviation",
    "hour_of_day",
    "day_of_week",
    "is_weekend",
    "is_night_transaction",
    "merchant_novelty",
    "transaction_velocity_1h",
    "transaction_velocity_24h",
    "amount_velocity_1h",
    "time_since_last_txn",
    "device_consistency",
    "location_anomaly",
    "payee_risk_score"
]


def generate_synthetic_data(n_samples: int = 10000):
    """Generate synthetic transaction data for training"""
    np.random.seed(42)
    
    # Generate features
    data = {
        "amount_log": np.random.normal(7, 2, n_samples),  # log of amount
        "amount_deviation": np.random.normal(0, 1.5, n_samples),
        "hour_of_day": np.random.randint(0, 24, n_samples),
        "day_of_week": np.random.randint(0, 7, n_samples),
        "is_weekend": np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),
        "is_night_transaction": np.random.choice([0, 1], n_samples, p=[0.85, 0.15]),
        "merchant_novelty": np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),
        "transaction_velocity_1h": np.random.poisson(1.5, n_samples),
        "transaction_velocity_24h": np.random.poisson(5, n_samples),
        "amount_velocity_1h": np.random.exponential(3000, n_samples),
        "time_since_last_txn": np.random.exponential(6, n_samples),
        "device_consistency": np.random.choice([0, 1], n_samples, p=[0.2, 0.8]),
        "location_anomaly": np.random.beta(2, 10, n_samples),
        "payee_risk_score": np.random.beta(2, 5, n_samples),
    }
    
    X = np.column_stack([data[f] for f in FEATURE_NAMES])
    
    # Generate labels based on realistic fraud patterns
    # Fraud is more likely when:
    # - High amount deviation
    # - Night transactions
    # - New merchant
    # - High velocity
    # - Unknown device
    fraud_probability = (
        0.1 +  # Base probability
        0.15 * (np.abs(data["amount_deviation"]) > 2) +
        0.1 * data["is_night_transaction"] +
        0.1 * data["merchant_novelty"] +
        0.15 * (data["transaction_velocity_1h"] > 3) +
        0.15 * (1 - data["device_consistency"]) +
        0.1 * (data["location_anomaly"] > 0.5)
    )
    
    # Add some noise
    fraud_probability = np.clip(fraud_probability + np.random.normal(0, 0.1, n_samples), 0, 1)
    
    # Generate binary labels
    y = (np.random.random(n_samples) < fraud_probability).astype(int)
    
    print(f"Generated {n_samples} samples")
    print(f"Fraud rate: {y.mean():.2%}")
    
    return X, y


def train_model():
    """Train CatBoost model with SMOTE balancing"""
    print("Generating synthetic data...")
    X, y = generate_synthetic_data(n_samples=10000)
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Apply SMOTE for balanced training
    print("Applying SMOTE balancing...")
    smote = SMOTE(random_state=42)
    X_train_balanced, y_train_balanced = smote.fit_resample(X_train, y_train)
    print(f"After SMOTE - Fraud rate: {y_train_balanced.mean():.2%}")
    
    # Train CatBoost
    print("Training CatBoost model...")
    model = CatBoostClassifier(
        iterations=500,
        learning_rate=0.05,
        depth=6,
        l2_leaf_reg=3,
        loss_function='Logloss',
        eval_metric='AUC',
        random_seed=42,
        verbose=100,
        early_stopping_rounds=50,
        use_best_model=True
    )
    
    model.fit(
        X_train_balanced, y_train_balanced,
        eval_set=(X_test, y_test)
    )
    
    # Evaluate
    from sklearn.metrics import classification_report, roc_auc_score
    
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]
    
    print("\n" + "="*50)
    print("Model Evaluation:")
    print("="*50)
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Fraud']))
    print(f"ROC-AUC: {roc_auc_score(y_test, y_prob):.4f}")
    
    # Feature importance
    print("\nFeature Importance:")
    importances = model.get_feature_importance()
    for name, imp in sorted(zip(FEATURE_NAMES, importances), key=lambda x: -x[1]):
        print(f"  {name}: {imp:.2f}")
    
    # Save model
    model.save_model("catboost_model.cbm")
    print("\nModel saved to catboost_model.cbm")
    
    return model


if __name__ == "__main__":
    train_model()

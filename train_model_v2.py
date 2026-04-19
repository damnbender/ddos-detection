import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier
import joblib
import sys
import os

def main():
    data_file = 'training_data.csv'

    if not os.path.exists(data_file):
        print(f"ERROR: {data_file} not found!")
        print("Run extract_features script first.")
        sys.exit(1)

    # Load data
    print("Loading training data...")
    df = pd.read_csv(data_file)
    print(f"  Total samples: {len(df)}")
    print(f"  Normal samples: {len(df[df['label'] == 0])}")
    print(f"  Attack samples: {len(df[df['label'] == 1])}")

    # Separate features and labels
    feature_cols = [col for col in df.columns if col != 'label']
    X = df[feature_cols]
    y = df['label']

    # Handle any NaN or infinity values
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0)

    # Split into train and test sets
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )

    print(f"\n  Training samples: {len(X_train)}")
    print(f"  Testing samples: {len(X_test)}")

    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Calculate scale_pos_weight for class imbalance
    n_normal = len(y_train[y_train == 0])
    n_attack = len(y_train[y_train == 1])
    if n_attack > 0:
        scale_weight = n_normal / n_attack
    else:
        scale_weight = 1
    print(f"\n  Class weight ratio: {scale_weight:.2f}")

    # Train XGBoost model with improved hyperparameters
    # - max_depth=4: prevents overfitting to single features
    # - colsample_bytree=0.7: forces model to use different features per tree
    # - subsample=0.8: uses random subsets of data per tree
    # - min_child_weight=3: prevents learning from tiny groups
    # - reg_alpha and reg_lambda: regularization to spread feature importance
    print("\nTraining XGBoost model...")
    model = XGBClassifier(
        n_estimators=300,
        max_depth=4,
        learning_rate=0.05,
        scale_pos_weight=scale_weight,
        colsample_bytree=0.7,
        subsample=0.8,
        min_child_weight=3,
        reg_alpha=1.0,
        reg_lambda=2.0,
        random_state=42,
        eval_metric='logloss'
    )

    model.fit(X_train_scaled, y_train)
    print("  Training complete!")

    # Evaluate
    print("\n" + "=" * 50)
    print("MODEL EVALUATION")
    print("=" * 50)

    y_pred = model.predict(X_test_scaled)

    print(f"\nAccuracy: {accuracy_score(y_test, y_pred):.4f}")

    print("\nClassification Report:")
    print(classification_report(y_test, y_pred,
                                target_names=['Normal', 'DDoS']))

    print("Confusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(f"  True Normal  (correctly identified): {cm[0][0]}")
    print(f"  False Alarm  (normal flagged as DDoS): {cm[0][1]}")
    print(f"  Missed Attack (DDoS flagged as normal): {cm[1][0]}")
    print(f"  True DDoS    (correctly detected): {cm[1][1]}")

    # Feature importance
    print("\nTop 10 Most Important Features:")
    importance = pd.Series(
        model.feature_importances_, index=feature_cols
    ).sort_values(ascending=False)

    for i, (feat, imp) in enumerate(importance.head(10).items()):
        print(f"  {i+1}. {feat}: {imp:.4f}")

    # Save model and scaler
    joblib.dump(model, 'ddos_model.pkl')
    joblib.dump(scaler, 'scaler.pkl')
    joblib.dump(feature_cols, 'feature_cols.pkl')

    print("\nModel saved to ddos_model.pkl")
    print("Scaler saved to scaler.pkl")
    print("Feature columns saved to feature_cols.pkl")

if __name__ == '__main__':
    main()

import cv2
import time
from ultralytics import YOLO

model = YOLO("best.pt")
cap = cv2.VideoCapture(0)

frame_count = 0
start_time = time.time()

while True:
    ret, frame = cap.read()

    if not ret:
        print("Could not access webcam.")
        break

    results = model(frame, verbose=False)

    frame_count += 1

    elapsed = time.time() - start_time

    if elapsed >= 10:
        fps = frame_count / elapsed
        print(f"Average FPS: {fps:.2f}")

        frame_count = 0
        start_time = time.time()

    cv2.imshow("KrishiNova FPS Test", frame)

    if cv2.waitKey(1) & 0xFF == ord("q"):
        break

cap.release()
cv2.destroyAllWindows()
# sensor_reader.py
import time
from gpiozero import DistanceSensor
from sender import send_distance, wait_userop_receipt

TRIG_PIN = 23
ECHO_PIN = 24
sensor = DistanceSensor(echo=ECHO_PIN, trigger=TRIG_PIN)

def read_distance_cm() -> float:
    distance_m = sensor.distance
    return distance_m * 100.0

def main():
    while True:
        dist = read_distance_cm()
        print(f"Distance: {dist:.2f} cm")

        uoh = send_distance(dist)
        print("sent userOp:", uoh)

        rec = wait_userop_receipt(uoh)
        print("receipt txHash:", rec.get("receipt", {}).get("transactionHash"))

        time.sleep(30)

if __name__ == "__main__":
    main()

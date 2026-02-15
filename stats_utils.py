import math
def calculate_confidence_interval(data: list[float], confidence: float = 1.96):
    n = len(data)
    mean = sum(data) / n
    variance = sum((x - mean) ** 2 for x in data) /n
    std_dev = math.sqrt(variance)
    margin_of_error = confidence * (std_dev / math.sqrt(n))
    return mean, (mean - margin_of_error, mean + margin_of_error)
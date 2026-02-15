import math
from config import MIN_DATA_POINTS
def calculate_confidence_interval(data: list[float], confidence: float = 1.96)->tuple[float, tuple[float,float]]:
    n = len(data)
    sum_x = 0
    sum_x_sq = 0
    for x in data:
        sum_x += x
        sum_x_sq += math.pow(x, 2)
    mean = sum_x / n
    variance = (sum_x_sq - (math.pow(sum_x, 2) / n)) / (n - 1)
    std_dev = math.sqrt(variance)
    margin_of_error = confidence * (std_dev / math.sqrt(n))
    confidence_interval = mean - margin_of_error, mean + margin_of_error
    return mean, confidence_interval


def linear_regression(x: list[int], y:list[float])->tuple[float,float]:
    n = len(x)
    if n < MIN_DATA_POINTS:
        return 0.0, 0.0
    sum_x = sum(x)
    sum_y = sum(y)
    sum_xy = sum(xi * yi for xi, yi in zip(x, y))
    sum_x_squared = sum(math.pow(xi, 2) for xi in x)
    denominator = (n * sum_x_squared - math.pow(sum_x, 2))
    if denominator == 0:
        return 0.0, (sum_y / n)
    m = (n * sum_xy - sum_x * sum_y) / denominator
    b = (sum_y - m * sum_x) / n
    return m, b


def get_peak_hour(hourly_volume: dict[int, float])->int:
    if not hourly_volume:
        return 0
    return max(hourly_volume, key=hourly_volume.get)


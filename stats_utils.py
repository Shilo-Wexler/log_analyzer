import math
def calculate_confidence_interval(data: list[float], confidence: float = 1.96)->tuple[float, tuple[float,float]]:
    n = len(data)
    mean = sum(data) / n
    variance = sum(math.pow((x - mean), 2) for x in data) /n
    std_dev = math.sqrt(variance)
    margin_of_error = confidence * (std_dev / math.sqrt(n))
    confidence_interval = mean - margin_of_error, mean + margin_of_error
    return mean, confidence_interval
def linear_regression(x: list[int], y:list[float])->tuple[float,float]:
    n = len(x)
    sum_x = sum(x)
    sum_y = sum(y)
    sum_xy = sum(xi * yi for xi, yi in zip(x, y))
    sum_x_squared = sum(math.pow(xi, 2) for xi in x)
    denominator = (n * sum_x_squared - math.pow(sum_x, 2))
    m = (n * sum_xy - sum_x * sum_y) / denominator
    b = (sum_y - m * sum_x) / n
    return m, b

